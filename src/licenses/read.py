"""How Windows and Office are licensed on a host, read over RTR, and the answer
the panel draws.

Windows only, for now. The licensing store this reads exists on no other
platform, so a host that is not Windows is not asked at all — and is said to be
unsupported, rather than shown an empty list that would read as "nothing on
this machine is licensed".

Read-only: the licensing store and the registry are queried and nothing is
changed. Nothing is activated, rearmed, installed or removed.
"""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from licenses.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _drain_log, _log, _rtr_one


t = strings("locales/licenses")

# The reads, by device id: `{"state", "at", "lics", "facts", "notes"}`. Written
# by the thread that reads a host and read by the screen, so always under
# `_lock`.
_reads = {}
_lock = threading.Lock()

# `LicenseStatus` as the licensing store reports it, named — the same table the
# local module uses, because the two must not disagree about what a number means.
STATUS = {
    "0": "unlicensed",
    "1": "licensed",
    "2": "grace",          # out-of-box grace
    "3": "grace",          # out-of-tolerance grace, e.g. hardware changed
    "4": "non_genuine",
    "5": "notification",   # the state that nags and eventually stops features
    "6": "grace",          # extended grace
}

# How a row is marked, by its status: red for what is not licensed, yellow for
# what is running out of time.
_LEVEL = {"licensed": "", "grace": "warning"}


def _parse(stdout, hostname, host_id):
    """One host's stdout into licence rows and facts, plus what the markers said."""
    lics, facts = [], []
    flags = {"truncated": False, "error": "", "no_oem": False}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#begin":
                pass  # only proves the script ran; `_rtr_one` already checked
            elif line == "#truncated":
                flags["truncated"] = True
            elif line == "#no-oem":
                flags["no_oem"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = [f.strip() for f in line.split("|")]
        if parts[0] == "fact" and len(parts) >= 4:
            facts.append({"host": hostname, "host_id": host_id, "section": parts[1],
                          "item": parts[2], "value": "|".join(parts[3:])})
        elif parts[0] == "lic" and len(parts) >= 9:
            kind, name, status, channel, key, expires, kms = parts[1:8]
            if not name:
                continue
            lics.append({
                "host": hostname,
                "host_id": host_id,
                "kind": kind,
                "name": name,
                # Named, not numbered: "1" is not an answer to "is this
                # activated". An unknown code keeps its number rather than being
                # silently called something it is not.
                "status": STATUS.get(status, status),
                "channel": channel,
                "key": key,
                "expires": expires,
                "kms": kms,
                "description": "|".join(parts[8:]),
                "ok": status == "1",
            })
    # Windows first, then Office, then anything else; and within each group the
    # ones that are not properly licensed, because they are why somebody looked.
    order = {"windows": 0, "office": 1}
    lics.sort(key=lambda r: (order.get(r["kind"], 2), r["ok"], r["name"].lower()))
    return lics, facts, flags


def licence_type(channel):
    """A product key channel as the kind of licence it is: `Volume:GVLK` is a
    volume licence activated by KMS. A channel with no name here is shown as
    the store gave it."""
    c = (channel or "").strip()
    low = c.lower()
    if not low:
        return ""
    if low.startswith("retail"):
        key = "retail"
    elif low.startswith("oem"):
        key = "oem"
    elif low == "volume:gvlk":
        key = "kms"
    elif low == "volume:mak":
        key = "mak"
    elif low.startswith("volume"):
        key = "volume"
    else:
        return c
    name = t("type." + key)
    # The store's own word beside ours, where it says more than ours does.
    return name if low == key else f"{name} ({c})"


def _c2r_type(release_ids):
    """The licence type a Click-to-Run product id ends in — `…2021Retail`,
    `…2021Volume` — for an Office the licensing store said nothing about."""
    kinds = []
    for rid in (release_ids or "").replace(";", ",").split(","):
        low = rid.strip().lower()
        key = "retail" if low.endswith("retail") else "volume" if low.endswith("volume") else ""
        if key and t("type." + key) not in kinds:
            kinds.append(t("type." + key))
    return ", ".join(kinds)


def _about(kind, rows, facts):
    """The details of one product: per licence its type and the end of its key,
    then what the host said beside them."""
    out = []
    for r in rows:
        # Which licence, when there is more than one of a kind.
        of = f" — {r['name']}" if len(rows) > 1 else ""
        if r["channel"]:
            out.append([t("fact.type") + of, licence_type(r["channel"])])
        if r["key"]:
            out.append([t("fact.key") + of, r["key"]])
    mine = [f for f in facts if f["section"] == kind]
    if kind == "office" and not rows:
        # Office is installed and the store listed no key for it: the type is
        # read off the product id, and the missing key is said, not left out.
        ids = next((f["value"] for f in mine if f["item"] == "Click-to-Run products"), "")
        if ids:
            if _c2r_type(ids):
                out.append([t("fact.type"), _c2r_type(ids)])
            out.append([t("fact.key"), t("fact.no_key")])
    return out + [[f["item"], f["value"]] for f in mine]


def _windows(platform):
    return (platform or "").strip().lower().startswith("win")


def columns():
    """Column headings, in the current language."""
    return [t("col.product"), t("col.status"), t("col.channel"), t("col.key"),
            t("col.expires"), t("col.kms")]


def _cells(r):
    # Named, not numbered — and a code this build has no name for keeps its
    # number rather than being called something it is not.
    key = "status." + r["status"]
    shown = t(key)
    return [r["name"], r["status"] if shown == key else shown, r["channel"],
            r["key"], r["expires"], r["kms"]]


def _read(hid, hostname, platform, token, base):
    """Read one host's licences over RTR, and say how it ended. Runs on a
    thread of its own; touches only the log queue and the network."""
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        lics, facts, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. A note, not a failure: whatever it did
            # manage to send is still good.
            notes.append(flags["error"])
        if flags["no_oem"]:
            notes.append(t("note.no_oem"))
        if not lics and not flags["error"]:
            # The store answered and had nothing with a key in it. Said out loud,
            # because on a Windows host it is a finding rather than a blank.
            notes.append(t("note.empty"))
        bad = sum(1 for r in lics if not r["ok"])
        _log(f"crowdstrike-panel: {hostname} — {len(lics)} licence(s), {bad} needing attention")
        return {"state": "done", "lics": lics, "facts": facts, "notes": notes}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's licences, read on request.

    ``{"id", "hostname", "platform"}``, as the ``crowdstrike`` inventory gives
    them. A host that is not Windows answers ``{"state": "unsupported"}`` and
    is never asked anything. Otherwise as the other sections' readers:
    ``"refresh": true`` reads the host again, ``"start": false`` only says what
    is already known, and a read answers ``scanning`` until it is ``done`` or
    ``failed``.
    """
    _sync_locale()
    _drain_log(host)
    hid = str(params.get("id") or "")
    if not hid:
        return {"state": "failed", "error": "no host id"}
    platform = params.get("platform") or ""
    if not _windows(platform):
        return {"state": "unsupported", "error": t("unsupported", os=platform or "?")}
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
    with _lock:
        _reads[hid] = {"state": "scanning", "at": 0.0, "started": time.time()}

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-licenses-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the licences of {hostname}")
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
        lics, facts = read["lics"], read["facts"]
        bad = sum(1 for r in lics if not r["ok"])
        # The answer first: is everything licensed, or how much is not.
        if lics:
            out["headline"] = t("ui.attention", n=bad) if bad else t("ui.all_ok")
        out["columns"] = columns()
        groups = []
        # Windows, then Office, then anything else — each a table of its own,
        # and after it what the host says about that product beside its keys.
        for kind in ("windows", "office", "other"):
            rows = [r for r in lics if (r["kind"] if r["kind"] in ("windows", "office") else "other") == kind]
            if rows:
                groups.append({"title": t("kind." + kind), "rows": [_cells(r) for r in rows],
                               "levels": [_LEVEL.get(r["status"], "error") for r in rows]})
            about = _about(kind, rows, facts)
            if about:
                groups.append({"title": t("ui.details_of", kind=t("kind." + kind)),
                               "columns": [t("col.item"), t("col.value")], "rows": about})
        out["groups"] = groups
        out["licenses"] = [dict({k: r.get(k, "") for k in (
            "kind", "name", "status", "channel", "key", "expires", "kms", "description", "ok")},
            type=licence_type(r["channel"])) for r in lics]
        out["facts"] = [{"section": f["section"], "item": f["item"], "value": f["value"]}
                        for f in facts]
    return out


_READERS["licenses"] = read_host
