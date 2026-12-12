"""What is running on a host, read over RTR, and the answer the panel draws."""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from processes.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


# The strings of this section, as crowdstrike-processes has them: its catalogs
# are copied to `locales/processes/`.
t = strings("locales/processes")

# The reads, by device id: `{"state", "at", "procs", "notes"}`. Written by
# the thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()


def _parse(stdout, hostname, host_id):
    """One host's stdout into process rows, plus what the metadata lines said.

    The parent's *name* is filled in here rather than on the endpoint: the
    endpoint would need the whole table before it could answer, which on Windows
    means a second pass and on Unix a `ps` per process. Here it is one pass over
    a list already in hand.

    That name is the point of the column. `ppid 4812` tells you nothing;
    `4812 explorer.exe` tells you a user double-clicked something, and
    `4812 winword.exe` tells you a document did.
    """
    rows, by_pid, flags = [], {}, {"truncated": False, "error": "", "no_owners": False}
    for line in (stdout or "").splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        if line.startswith("#"):
            if line == "#begin":
                pass  # only proves the script ran; `_rtr_one` already checked
            elif line == "#truncated":
                flags["truncated"] = True
            elif line == "#no-owners":
                flags["no_owners"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        # The command line is last and is the one field that may contain a pipe
        # of its own, so the split is bounded and the remainder kept whole.
        parts = line.split("|", 7)
        if len(parts) < 8:
            continue
        name, pid, ppid, parent, user, started, path, cmd = (p.strip() for p in parts)
        if not pid:
            continue
        # `ps` gives no executable path; the first word of the command line is
        # the closest thing to one, and is only used when the path is absent.
        if not path and cmd.startswith("/"):
            path = cmd.split()[0]
        row = {
            "host": hostname,
            "host_id": host_id,
            "name": name or (path.rsplit("/", 1)[-1] if path else ""),
            "pid": pid,
            "ppid": ppid,
            "parent": parent,
            "user": user,
            "started": started,
            "path": path,
            "cmd": cmd,
        }
        rows.append(row)
        by_pid[pid] = row["name"]
    # Fill in parent names from the table itself.
    for r in rows:
        if not r["parent"]:
            r["parent"] = by_pid.get(r["ppid"], "")
    rows.sort(key=lambda r: (r["name"].lower(), _int(r["pid"])))
    return rows, flags


def _int(v):
    """A pid as a number for sorting, and 0 for anything that is not one."""
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def columns():
    """Column headings, in the current language. A function rather than a
    constant, which would freeze whichever language the module was imported in."""
    return [t("col.process"), t("col.pid"), t("col.parent"),
            t("col.owner"), t("col.started"), t("col.cmd")]


def _cells(r):
    parent = r.get("parent", "")
    ppid = r.get("ppid", "")
    # The parent as "4812 explorer.exe" — the pid alone identifies nothing, the
    # name alone cannot be followed back up the tree.
    parent = f"{ppid} {parent}".strip() if (ppid or parent) else ""
    return [r.get("name", ""), r.get("pid", ""), parent, r.get("user", ""),
            r.get("started", ""), r.get("cmd", "")]


def _read(hid, hostname, platform, token, base):
    """Read one host's processes over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `procs` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own;
    touches only the log queue and the network.
    """
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["no_owners"]:
            # Said plainly, because a blank Owner column otherwise reads as
            # "nobody" when it means "not asked": looking an owner up is a call
            # per process, and on a busy host those cost more than the column is
            # worth — a list without owners beats a read that times out.
            notes.append(t("note.no_owners"))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not rows and not notes:
            notes.append(t("note.empty"))
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} process(es)")
        return {"state": "done", "procs": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's processes, read on request.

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

    threading.Thread(target=run, name=f"panel-processes-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the processes of {hostname}")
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
        rows = read["procs"]
        # How many, and whose: the four accounts running the most.
        users = {}
        for r in rows:
            if r.get("user"):
                users[r["user"]] = users.get(r["user"], 0) + 1
        breakdown = ", ".join(f"{n} {u}" for u, n in
                              sorted(users.items(), key=lambda kv: -kv[1])[:4])
        out["headline"] = t("host.summary", n=len(rows)) + (f" — {breakdown}" if breakdown else "")
        out["columns"] = columns()
        out["groups"] = [{"title": "", "rows": [_cells(r) for r in rows],
                          "empty": t("host.nothing")}]
        out["procs"] = [{k: r.get(k, "") for k in (
            "name", "pid", "ppid", "parent", "user", "started", "path", "cmd")}
            for r in rows]
    return out


_READERS["processes"] = read_host
