"""A host's accounts and who is signed in on it, read over RTR, and the answer
the panel draws: whoever is signed in now first, everybody else below.

Read-only: the accounts, their groups and the sessions are listed and nothing
is changed.
"""

import threading
import time

from accounts.scripts import MAX_ROWS_PER_HOST, _script_for
from app import _sync_locale, strings
from frame import _READERS
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


t = strings("locales/accounts")

# The reads, by device id: `{"state", "at", "accounts", "notes"}`. Written by
# the thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()

# A session's states, best first: somebody is at it; it is open and nobody is;
# the account is signed in and the host did not say more.
_STATES = ("active", "idle", "in")


def _short(name):
    """An account name without its machine or domain, for matching the session
    lists, which mostly leave that off."""
    return (name or "").rsplit("\\", 1)[-1].strip().lower()


def _parse(stdout, hostname, host_id):
    """One host's stdout into account rows, each with the `state` of its
    session ("" when it has none), plus what the metadata lines said."""
    rows = []
    flags = {"truncated": False, "error": "", "no_admins": False, "no_lastlogon": False}
    sessions, owners, console = {}, set(), ""
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#truncated":
                flags["truncated"] = True
            elif line == "#admins=unknown":
                flags["no_admins"] = True
            elif line == "#no-lastlogon":
                flags["no_lastlogon"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = [p.strip() for p in line.split("|")]
        if parts[0] == "acct" and len(parts) >= 11:
            kind, aid, name, full, enabled, admin, last, used, home, shell = parts[1:11]
            if not name:
                continue
            if kind == "domain" and aid.startswith("S-1-12-1-"):
                kind = "entra"
            rows.append({
                "host": hostname, "host_id": host_id, "kind": kind, "id": aid,
                "name": name, "full": full, "enabled": enabled, "admin": admin,
                "last": last, "used": used, "home": home, "shell": shell, "state": "",
            })
        elif parts[0] == "sess" and len(parts) >= 3 and parts[1]:
            state = parts[2] if parts[2] in _STATES else "in"
            who = parts[1].lower()
            # Several sessions of one account: the best of them is its state.
            if who not in sessions or _STATES.index(state) < _STATES.index(sessions[who]):
                sessions[who] = state
        elif parts[0] == "owner" and len(parts) >= 2 and parts[1]:
            owners.add(parts[1].lower())
        elif parts[0] == "console" and len(parts) >= 2:
            console = parts[1].lower()

    # Whoever is at the machine itself is active — unless the session list
    # already said what state that account is in, and it knows better.
    if console and _short(console) not in {_short(s) for s in sessions}:
        sessions[console] = "active"
    # An owner of a running desktop is signed in, whatever else is not known.
    for who in owners:
        if _short(who) not in {_short(s) for s in sessions}:
            sessions[who] = "in"

    qualified = owners | ({console} if "\\" in console else set())
    for who, state in sessions.items():
        mine = [r for r in rows if _short(r["name"]) == _short(who)]
        if len(mine) > 1:
            # A local and a domain account of one name: the session list does
            # not say which, the owners of the desktops do.
            exact = [r for r in mine if r["name"].lower() in qualified or r["name"].lower() == who]
            mine = exact or mine
        if not mine:
            # Signed in, and not among the accounts the host listed — a domain
            # account with no profile yet, say. Still shown: it is here.
            mine = [{"host": hostname, "host_id": host_id, "kind": "session", "id": "",
                     "name": who, "full": "", "enabled": "", "admin": "", "last": "",
                     "used": "", "home": "", "shell": "", "state": ""}]
            rows.extend(mine)
        for r in mine:
            r["state"] = state
    order = {"local": 0, "domain": 1, "entra": 1, "session": 1, "system": 2}
    rows.sort(key=lambda r: (order.get(r["kind"], 3), r["name"].lower()))
    return rows, flags


def _yes_no(v):
    """1 and 0 in words; blank stays blank — "could not tell" is not "no"."""
    return t("yes") if v == "1" else t("no") if v == "0" else ""


# The columns a row can have, as (heading key, cell). Last sign-in, profile
# use, home and shell are shown only where some account on this host has one.
_FIELDS = (
    ("col.account", lambda r: r["name"]),
    ("col.full", lambda r: r["full"]),
    ("col.kind", lambda r: t("kind." + r["kind"])),
    ("col.admin", lambda r: _yes_no(r["admin"])),
    ("col.enabled", lambda r: _yes_no(r["enabled"])),
    ("col.last", lambda r: r["last"]),
    ("col.used", lambda r: r["used"]),
    ("col.home", lambda r: r["home"]),
    ("col.shell", lambda r: r["shell"]),
)
_OPTIONAL = {"col.full": "full", "col.last": "last", "col.used": "used",
             "col.home": "home", "col.shell": "shell"}


def _fields(rows):
    return [f for f in _FIELDS
            if f[0] not in _OPTIONAL or any(r[_OPTIONAL[f[0]]] for r in rows)]


def _read(hid, hostname, platform, token, base):
    """Read one host's accounts over RTR, and say how it ended. Runs on a
    thread of its own; touches only the log queue and the network."""
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["no_admins"]:
            # A blank Administrator column otherwise reads as "nobody is".
            notes.append(t("note.no_admins"))
        if flags["no_lastlogon"]:
            notes.append(t("note.no_lastlogon"))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. A note, not a failure: the rows it
            # did manage to send are still good.
            notes.append(flags["error"])
        if not rows and not notes:
            notes.append(t("note.empty"))
        now = sum(1 for r in rows if r["state"])
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} account(s), {now} signed in")
        return {"state": "done", "accounts": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's accounts, read on request.

    ``{"id", "hostname", "platform"}``, as the ``crowdstrike`` inventory gives
    them. As the other sections' readers: ``"refresh": true`` reads the host
    again, ``"start": false`` only says what is already known, and a read
    answers ``scanning`` until it is ``done``, ``skipped`` or ``failed``.
    """
    _sync_locale()
    _drain_log(host)
    hid = str(params.get("id") or "")
    if not hid:
        return {"state": "failed", "error": "no host id"}
    platform = params.get("platform") or ""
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

    threading.Thread(target=run, name=f"panel-accounts-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the accounts of {hostname}")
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
        rows = read["accounts"]
        fields = _fields(rows)
        heads = [t(key) for key, _ in fields]

        def cells(r):
            return [cell(r) for _, cell in fields]

        # Signed in now, whoever is at the machine first; then everybody else,
        # people before the services' accounts.
        now = sorted((r for r in rows if r["state"]),
                     key=lambda r: (_STATES.index(r["state"]), r["name"].lower()))
        people = [r for r in rows if not r["state"] and r["kind"] != "system"]
        system = [r for r in rows if not r["state"] and r["kind"] == "system"]
        out["headline"] = t("host.summary", n=len(rows), now=len(now))
        out["columns"] = heads
        groups = [
            {"title": t("host.now", n=len(now)),
             "columns": [t("col.state")] + heads,
             "rows": [[t("state." + r["state"])] + cells(r) for r in now],
             "empty": t("host.nobody")},
            {"title": t("host.others", n=len(people)),
             "rows": [cells(r) for r in people], "empty": t("host.no_others")},
        ]
        if system:
            groups.append({"title": t("host.system", n=len(system)),
                           "rows": [cells(r) for r in system]})
        out["groups"] = groups
        out["accounts"] = [{k: r.get(k, "") for k in (
            "kind", "id", "name", "full", "enabled", "admin", "last", "used",
            "home", "shell", "state")} for r in rows]
    return out


_READERS["accounts"] = read_host
