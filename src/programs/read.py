"""The programs installed on a host, read over RTR, and the answer the panel draws."""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from programs.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


# The strings of this section, as crowdstrike-programs has them: its catalogs
# are copied to `locales/programs/`.
t = strings("locales/programs")

# The reads, by device id: `{"state", "at", "programs", "notes"}`. Written by
# the thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()


def _parse(stdout, hostname, host_id):
    """One host's stdout into program rows, plus what the metadata lines said.

    Deduplicated on (name, version, scope, user): a machine-wide product can be
    registered in both the 64-bit and the 32-bit `Uninstall` view, and the same
    package can be reported by two managers on Linux. The local `programs`
    module drops those the same way, so the two agree on what "installed" counts
    as.
    """
    seen, rows = set(), []
    flags = {"truncated": False, "error": ""}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#begin":
                pass  # only proves the script ran; `_rtr_one` already checked
            elif line == "#truncated":
                flags["truncated"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = [f.strip() for f in line.split("|")]
        if len(parts) < 6:
            continue
        source, name, version, publisher, scope, location = parts[:6]
        user = parts[6] if len(parts) > 6 else ""
        if not name:
            continue
        key = (name.lower(), version, scope, user)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "host": hostname,
            "host_id": host_id,
            "source": source,
            "name": name,
            "version": version,
            "publisher": publisher,
            "scope": scope,
            "location": location,
            "user": user,
        })
    rows.sort(key=lambda r: (r["name"].lower(), r["version"]))
    return rows, flags


def columns():
    """Column headings, in the current language. A function rather than a
    constant, which would freeze whichever language the module was imported in."""
    return [t("col.name"), t("col.version"), t("col.publisher"),
            t("col.source"), t("col.scope"), t("col.location")]


def _cells(r):
    # Scope carries the account for a per-user install: "user" alone answers the
    # wrong question on a shared machine, where *whose* matters more than that it
    # was somebody's.
    scope = r.get("scope", "")
    if r.get("user"):
        scope = f"{scope} · {r['user']}"
    return [r.get("name", ""), r.get("version", ""), r.get("publisher", ""),
            r.get("source", ""), scope, r.get("location", "")]


def _read(hid, hostname, platform, token, base):
    """Read one host's programs over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `programs` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own;
    touches only the log queue and the network.
    """
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not rows and not notes:
            notes.append(t("note.empty"))
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} program(s)")
        return {"state": "done", "programs": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's programs, read on request.

    ``{"id", "hostname", "platform"}``, as the ``crowdstrike`` inventory gives
    them. ``"refresh": true`` reads the host again; ``"start": false`` only says
    what is already known, for a host that is offline and cannot be asked.

    Returns at once. A read takes seconds, so this starts it and answers
    ``{"state": "scanning"}``; the caller asks again until it is ``done``,
    ``failed`` or ``skipped``. A finished read is kept, and answered from until
    a refresh — a failure too, so that a caller that polls does not start a new
    read on every frame of a screen that shows the error.
    """
    _sync_locale()
    _drain_log(host)
    hid = str(params.get("id") or "")
    if not hid:
        return {"state": "failed", "error": "no host id"}
    with _lock:
        known = dict(_reads.get(hid) or {})
    if known and (known["state"] == "scanning" or not params.get("refresh")):
        return _read_answer(known)
    if not params.get("start", True):
        return _read_answer(known) if known else {"state": "none"}

    # The token is fetched here, on the dispatch thread: a thread must not use
    # the host bridge.
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"crowdstrike-panel: auth failed: {exc}")
        return {"state": "failed", "error": str(exc)}
    hostname = params.get("hostname") or hid
    platform = params.get("platform") or ""
    with _lock:
        _reads[hid] = {"state": "scanning", "at": 0.0, "started": time.time()}

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-programs-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the programs of {hostname}")
    return {"state": "scanning"}


def _read_answer(read):
    """What `read_host` says about a read, ready to show."""
    out = {
        "state": read["state"],
        "at": read.get("at", 0.0),
        "error": read.get("error", ""),
        "notes": list(read.get("notes", [])),
    }
    if read["state"] == "scanning":
        out["elapsed"] = int(time.time() - read.get("started", time.time()))
    if read["state"] == "done":
        rows = read["programs"]
        # How many, and how they split between the machine and its users: on a
        # shared machine that is the first thing asked.
        by_scope = {}
        for r in rows:
            by_scope[r.get("scope") or "?"] = by_scope.get(r.get("scope") or "?", 0) + 1
        breakdown = ", ".join(f"{n} {k}" for k, n in sorted(by_scope.items()))
        out["headline"] = t("host.summary", n=len(rows)) + (f" — {breakdown}" if breakdown else "")
        out["columns"] = columns()
        out["groups"] = [{"title": "", "rows": [_cells(r) for r in rows],
                          "empty": t("host.nothing")}]
        out["programs"] = [{k: r.get(k, "") for k in (
            "name", "version", "publisher", "source", "scope", "location", "user")}
            for r in rows]
    return out


_READERS["apps"] = read_host
