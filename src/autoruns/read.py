"""What starts by itself on a host, read over RTR, and the answer the panel draws."""

import threading
import time

from app import _host, _sync_locale, m, strings
from autoruns.family import FAMILIES, OTHER, family_of, row_level
from autoruns.sign import MISSING, candidate, names_a_file, publisher, verdicts, verify_passes
from frame import _READERS, _panel
from autoruns.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


# The strings of this section, as crowdstrike-autoruns has them: its catalogs
# are copied to `locales/autoruns/`.
t = strings("locales/autoruns")

# The reads, by device id: `{"state", "at", "autoruns", "notes"}`. Written by
# the thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()


def _parse(stdout, hostname, host_id):
    """One host's stdout into autorun rows, plus what the metadata lines said.

    Deduplicated on (source, name, command, scope): the Run family is read in
    both the native and the WOW6432Node view, and the same unit can be listed by
    two systemd paths.

    Disabled entries are kept, not dropped. A disabled autostart that has no
    business existing is still a finding — it is one command away from running —
    so `enabled` is a column rather than a filter.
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
        source, name, command, location, scope, enabled = parts[:6]
        if not name and not command:
            continue
        # "user:CORP\alice" carries the account; the column shows both, and the
        # scope stays comparable across hosts.
        who = ""
        if scope.startswith("user:"):
            scope, who = "user", scope[5:]
        key = (source, name.lower(), command.lower(), scope, who)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "host": hostname,
            "host_id": host_id,
            "source": source,
            "name": name,
            "command": command,
            "location": location,
            "scope": scope,
            "user": who,
            "enabled": enabled == "1",
        })
    rows.sort(key=lambda r: (r["source"], r["name"].lower()))
    return rows, flags


def columns():
    """Column headings, in the current language. A function rather than a
    constant, which would freeze whichever language the module was imported in."""
    return [t("col.source"), t("col.name"), t("col.command"), t("col.publisher"),
            t("col.scope"), t("col.enabled"), t("col.location")]


def _cells(r):
    scope = r.get("scope", "")
    if r.get("user"):
        scope = f"{scope} · {r['user']}"
    # The publisher in words as well as in colour: somebody not telling red
    # from grey gets the whole finding from the column, and the colour is only
    # how the eye finds the row in three hundred.
    return [r.get("source", ""), r.get("name", ""), r.get("command", ""),
            publisher(r, t), scope, t("col.yes") if r.get("enabled") else t("col.no"), r.get("location", "")]


def _read(hid, hostname, platform, token, base):
    """Read one host's autostarts over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `autoruns` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own;
    touches only the log queue and the network.
    """
    try:
        asked = []

        def signatures(printed):
            # Windows only: there is no Authenticode elsewhere. The programs
            # the entries name, each once, in the order they are numbered.
            if not platform.strip().lower().startswith("win"):
                return []
            found, _ = _parse(printed, hostname, hid)
            asked.extend(sorted({candidate(r["command"]) for r in found} - {""}))
            return verify_passes(asked)

        stdout = _rtr_one(hid, _script_for(platform), token, base, then=signatures)
        rows, flags = _parse(stdout, hostname, hid)
        said = verdicts(stdout)
        number = {c: i for i, c in enumerate(asked)}
        for r in rows:
            verdict = said.get(number.get(candidate(r["command"]), -1))
            if verdict is None:
                continue
            status, kind, signer = verdict
            # "File not found" only of a command that names a file: plenty name
            # something else, and it would be a lie about every one of them.
            if status == MISSING and not names_a_file(r["command"]):
                continue
            r.update(signature=status, sig_kind=kind, signer=signer)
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
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} autostart(s)")
        return {"state": "done", "autoruns": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's autostarts, read on request.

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
    # The kind that was open stays open across a refresh.
    family = known.get("family", "")

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        done["family"] = family
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-autoruns-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the autostarts of {hostname}")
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
        rows = read["autoruns"]
        # How many, and where they come from, most first: forty services and two
        # Run keys is a different machine from two services and forty Run keys.
        by_source = {}
        for r in rows:
            by_source[r["source"]] = by_source.get(r["source"], 0) + 1
        breakdown = ", ".join(f"{n} {k}" for k, n in sorted(by_source.items(),
                                                            key=lambda kv: -kv[1]))
        out["headline"] = t("host.summary", n=len(rows)) + (f" — {breakdown}" if breakdown else "")
        out["columns"] = columns()
        # One kind of autostart at a time, as the local autoruns module shows
        # them: everything at once is hundreds of rows and a page to scroll
        # through, not one to read. Kinds this host has none of are not offered.
        by_family = {}
        for r in rows:
            by_family.setdefault(family_of(r["source"]), []).append(r)
        order = [k for k, _ in FAMILIES if k in by_family] + ([OTHER] if OTHER in by_family else [])
        opened = read.get("family") if read.get("family") in by_family else (order[0] if order else "")
        out["tabs"] = [{"key": k, "title": f"{t('family.' + k)} · {len(by_family[k])}",
                        "open": k == opened} for k in order]
        out["tab_method"] = "startup_family"
        # How many rows are marked, said once at the top: a count of things
        # worth looking at is the reason to look; finding them by eye is not.
        flagged = sum(1 for r in rows if row_level(r.get("signature", "")))
        if flagged:
            out["notes"].append(t("host.flagged", n=flagged))
        shown = by_family.get(opened, [])
        out["groups"] = [{"title": "", "rows": [_cells(r) for r in shown],
                          "levels": [row_level(r.get("signature", "")) for r in shown],
                          "empty": t("host.nothing")}]
        out["autoruns"] = [{k: r.get(k, "") for k in (
            "source", "name", "command", "location", "scope", "user", "enabled",
            "signature", "signer", "sig_kind")} for r in rows]
    return out


@m.method("startup_family")
def startup_family(params, host):
    """Show another kind of autostart: ``{"id", "key"}``. Nothing is read again."""
    hid = str(params.get("id") or "")
    with _lock:
        if hid in _reads:
            _reads[hid]["family"] = str(params.get("key") or "")
    if _host(hid) is None:
        return _panel(hid, "overview", host)
    return _panel(hid, "startup", host)


_READERS["startup"] = read_host
