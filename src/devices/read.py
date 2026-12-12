"""The devices attached to a host, now and before, read over RTR, and the answer the panel draws."""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from devices.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


# The strings of this section, as crowdstrike-devices has them: its catalogs
# are copied to `locales/devices/`.
t = strings("locales/devices")

# The reads, by device id: `{"state", "at", "devices", "notes"}`. Written by
# the thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()


def _parse(stdout, hostname, host_id):
    """One host's stdout into device rows, plus what the metadata lines said.

    Rows are merged on the local module's key — vendor:product:serial — so a
    device that appears both in the history and in the live list becomes a single
    connected row rather than two rows contradicting each other.
    """
    merged, flags = {}, {"present": "ok", "truncated": False, "history": True, "error": ""}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#truncated":
                flags["truncated"] = True
            elif line == "#present=unknown":
                flags["present"] = "unknown"
            elif line == "#history=none":
                flags["history"] = False
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        category, dtype, did, vendor, product, serial, connected = (p.strip() for p in parts[:7])
        key = f"{category}:{did}:{serial}"
        row = merged.get(key)
        if row is None:
            merged[key] = {
                "host": hostname,
                "host_id": host_id,
                "category": category,
                "type": dtype,
                "id": did,
                "vendor": vendor,
                "product": product,
                "serial": serial,
                "connected": connected == "1",
            }
            continue
        # Seen twice: present wins over history, and whichever sighting carried a
        # name keeps it — the journal often has strings the live entry lacks, and
        # the other way round.
        row["connected"] = row["connected"] or connected == "1"
        for field, value in (("vendor", vendor), ("product", product), ("type", dtype)):
            if not row.get(field) and value:
                row[field] = value
    return list(merged.values()), flags


def columns():
    """Column headings, in the current language.

    A function rather than a constant: the headings are translated, and a
    constant would freeze whichever language the module was imported in.
    """
    return [t("col.category"), t("col.type"), t("col.id"),
            t("col.vendor"), t("col.product"), t("col.serial")]


def _cells(d):
    return [d.get(k, "") for k in ("category", "type", "id", "vendor", "product", "serial")]


def _read(hid, hostname, platform, token, base):
    """Read one host's devices over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `devices` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own;
    touches only the log queue and the network.
    """
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["present"] == "unknown":
            # "Nothing is plugged in" is a much stronger claim than "we could
            # not tell", and the wrong one: said, rather than left to an empty
            # table.
            notes.append(t("note.present_unknown"))
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not flags["history"]:
            notes.append(t("note.no_history"))
        if not rows and not notes:
            notes.append(t("note.empty"))
        now = sum(1 for d in rows if d["connected"])
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} device(s), {now} connected now")
        return {"state": "done", "devices": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's devices, read on request.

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

    threading.Thread(target=run, name=f"panel-devices-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the devices of {hostname}")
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
        rows = read["devices"]
        now = [_cells(d) for d in rows if d["connected"]]
        before = [_cells(d) for d in rows if not d["connected"]]
        out["headline"] = t("host.summary", n=len(rows), now=len(now), before=len(before))
        out["columns"] = columns()
        # Connected first: it is the smaller and the more certain of the two.
        out["groups"] = [
            {"title": t("host.connected", n=len(now)), "rows": now,
             "empty": t("host.nothing_attached")},
            {"title": t("host.previously", n=len(before)), "rows": before,
             "empty": t("host.nothing_history")},
        ]
        out["devices"] = [{k: d.get(k, "") for k in (
            "category", "type", "id", "vendor", "product", "serial", "connected")}
            for d in rows]
    return out


_READERS["devices"] = read_host
