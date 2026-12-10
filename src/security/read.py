"""How a host is protected, read over RTR, and the answer the panel draws: the
protection products on it, its firewall and every rule, the encryption of its
disks, and the settings that harden it — a table each, one open at a time.

Read-only: everything is listed and nothing is changed.
"""

import threading
import time

from app import _host, _sync_locale, m, strings
from frame import _READERS, _panel
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one
from security import products
from security.scripts import MAX_ROWS_PER_HOST, _script_for


t = strings("locales/security")

# The reads, by device id: `{"state", "at", "found", "notes", "part"}`. Written
# by the thread that reads a host and read by the screen, so always under
# `_lock`.
_reads = {}
_lock = threading.Lock()

# The tables, in the order of their tabs.
PARTS = ("products", "firewall", "encryption", "hardening")

ERROR, WARNING = "error", "warning"

# A hardening setting: the value that is fine, and how its opposite is marked.
# Not everything that is off is a weakness — LSA protection and Credential
# Guard are off on most machines, and marking them would mark every host — so
# those are stated and left uncoloured.
_SETTINGS = {
    "secureboot": ("1", WARNING),
    "tpm": ("1", ""),
    "uac": ("1", ERROR),
    "rdp": ("0", WARNING),
    "rdp_nla": ("1", ERROR),
    "smb1": ("0", ERROR),
    "lsa": ("1", ""),
    "credguard": ("1", ""),
    "wdigest": ("0", ERROR),
    "tamper": ("1", ERROR),
    "apparmor": ("1", ERROR),
    "mac": ("1", ERROR),
    "ssh": ("", ""),
    "sip": ("1", ERROR),
    "gatekeeper": ("1", ERROR),
}
# Settings whose value is a word of the host's own, and what each word is.
_WORDS = {
    "selinux": {"enforcing": "", "permissive": WARNING, "disabled": ERROR},
    "ssh_root": {"no": "", "prohibit-password": "", "without-password": "",
                 "forced-commands-only": "", "yes": ERROR},
    "ssh_password": {"no": "", "yes": WARNING},
}

_PROTOCOL = {"1": "ICMPv4", "6": "TCP", "17": "UDP", "47": "GRE", "58": "ICMPv6", "256": ""}
_ENC_METHOD = {"1": "AES-128 + diffuser", "2": "AES-256 + diffuser", "3": "AES-128",
               "4": "AES-256", "5": "hardware", "6": "XTS-AES-128", "7": "XTS-AES-256"}


def _os(platform):
    p = (platform or "").strip().lower()
    return "win" if p.startswith("win") else "mac" if p.startswith("mac") else "linux"


def _parse(stdout, platform):
    """One host's stdout into what was found — products, firewalls, rules,
    volumes, settings — plus what the metadata lines said."""
    os_ = _os(platform)
    found = {"products": [], "firewalls": [], "rules": [], "raw": [], "volumes": [],
             "settings": []}
    flags = {"truncated": False, "errors": [], "no_wsc": False, "no_fw": False,
             "fw_unknown": False, "enc_unknown": False}
    by_product, mp = {}, {}

    def product(name, kind):
        row = by_product.get(name)
        if row is None:
            row = by_product[name] = {
                "name": name, "kind": kind, "running": "", "on": "", "fresh": "",
                "signatures": "", "version": "", "start": "", "seen": []}
            found["products"].append(row)
        return row

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#truncated":
                flags["truncated"] = True
            elif line == "#wsc=none":
                flags["no_wsc"] = True
            elif line == "#fw=none":
                flags["no_fw"] = True
            elif line == "#fw=unknown":
                flags["fw_unknown"] = True
            elif line == "#enc=unknown":
                flags["enc_unknown"] = True
            elif line.startswith("#err=") and line[5:].strip():
                flags["errors"].append(line[5:].strip())
            continue
        parts = [p.strip() for p in line.split("|")]
        what, n = parts[0], len(parts)
        if what == "svc" and n >= 5:
            known = products.by_name(os_, parts[1])
            if known is None:
                continue
            row = product(known[0], known[1])
            # Several services of one product: it runs if any of them does.
            if parts[2] == "1" or not row["running"]:
                row["running"] = parts[2]
            row["start"] = row["start"] or parts[3]
            row["version"] = row["version"] or parts[4]
            if "service" not in row["seen"]:
                row["seen"].append("service")
        elif what == "wsc" and n >= 4 and parts[1]:
            known = products.by_word(parts[1])
            row = product(known[0], known[1]) if known else product(parts[1], products.AV)
            row["on"], row["fresh"] = parts[2], parts[3]
            if "wsc" not in row["seen"]:
                row["seen"].append("wsc")
        elif what == "mp" and n >= 3:
            mp[parts[1]] = "|".join(parts[2:])
        elif what == "fw" and n >= 6:
            found["firewalls"].append({"name": parts[1], "on": parts[2], "inbound": parts[3],
                                       "outbound": parts[4], "current": parts[5]})
        elif what == "rule" and n >= 12:
            found["rules"].append(dict(zip(
                ("name", "dir", "action", "on", "proto", "lports", "rports", "raddr",
                 "program", "profiles", "group"), parts[1:11] + ["|".join(parts[11:])])))
        elif what == "raw" and n >= 4:
            found["raw"].append({"tool": parts[1], "where": parts[2], "text": "|".join(parts[3:])})
        elif what == "enc" and n >= 5:
            found["volumes"].append({"volume": parts[1], "protected": parts[2],
                                     "state": parts[3], "method": parts[4]})
        elif what == "hard" and n >= 3:
            found["settings"].append({"key": parts[1], "value": parts[2],
                                      "detail": parts[3] if n > 3 else ""})

    if mp:
        # What Defender says of itself is better than what is said about it.
        row = product("Microsoft Defender Antivirus", products.AV)
        row["on"] = mp.get("realtime", row["on"])
        row["signatures"] = mp.get("signatures", "")
        row["version"] = mp.get("version", "") or row["version"]
        row["mode"] = mp.get("mode", "")
        if "defender" not in row["seen"]:
            row["seen"].append("defender")
        if mp.get("tamper", "") != "":
            found["settings"].append({"key": "tamper", "value": mp["tamper"], "detail": ""})
    order = {products.EDR: 0, products.AV: 1, products.MONITOR: 2, products.AGENT: 3}
    found["products"].sort(key=lambda r: (order.get(r["kind"], 4), r["name"].lower()))
    # The rules that are on first, what comes in before what goes out.
    found["rules"].sort(key=lambda r: (r["on"] != "1", r["dir"] != "1", r["name"].lower()))
    return found, flags


# --------------------------------------------------------------------------- #
# What is worth a mark. One place for it, so that the count at the top and the
# colour of a row cannot disagree.
# --------------------------------------------------------------------------- #
def _protects(r):
    return r["kind"] in (products.EDR, products.AV)


def _product_level(r, rows):
    if r["running"] == "0":
        return ERROR  # installed, and not running
    if r["on"] == "0":
        # Defender steps aside when another product protects the machine; that
        # is how it is meant to be, and not a thing to mark.
        if r["name"] == "Microsoft Defender Antivirus" and any(
                o is not r and _protects(o) and o["running"] != "0" and o["on"] != "0"
                for o in rows):
            return ""
        return ERROR
    if r["fresh"] == "0":
        return WARNING
    return ""


def _firewall_level(f, all_):
    if f["on"] != "0":
        return ""
    # Windows: every profile is a firewall of its own. Elsewhere one of several
    # tools is enough, and the ones not used are not a fault.
    profiles = any(o["current"] != "" for o in all_)
    return ERROR if profiles or not any(o["on"] == "1" for o in all_) else ""


def _volume_level(v):
    return WARNING if v["protected"] == "0" else ""


def _setting_level(s, settings):
    key, value = s["key"], s["value"].lower()
    if key in _WORDS:
        return _WORDS[key].get(value, "")
    good, bad = _SETTINGS.get(key, ("", ""))
    return bad if good and value in ("0", "1") and value != good else ""


def _flagged(found):
    """How many rows of each table are marked."""
    return {
        "products": sum(1 for r in found["products"] if _product_level(r, found["products"])),
        "firewall": sum(1 for f in found["firewalls"] if _firewall_level(f, found["firewalls"])),
        "encryption": sum(1 for v in found["volumes"] if _volume_level(v)),
        "hardening": sum(1 for s in found["settings"] if _setting_level(s, found["settings"])),
    }


# --------------------------------------------------------------------------- #
# The tables.
# --------------------------------------------------------------------------- #
def _flag(v, yes="yes", no="no"):
    """1 and 0 in words; blank stays blank — "could not tell" is not "no"."""
    return t(yes) if v == "1" else t(no) if v == "0" else ""


def _products_groups(found):
    rows = found["products"]

    def signatures(r):
        return r["signatures"] or _flag(r["fresh"], "sig.fresh", "sig.stale")

    def protection(r):
        if r["on"] == "0" and "passive" in r.get("mode", "").lower():
            return t("passive")
        return _flag(r["on"], "on", "off")

    return [{
        "title": "",
        "columns": [t("col.product"), t("col.kind"), t("col.running"), t("col.protection"),
                    t("col.signatures"), t("col.version"), t("col.seen")],
        "rows": [[r["name"], t("kind." + r["kind"]), _flag(r["running"]), protection(r),
                  signatures(r), r["version"],
                  ", ".join(t("seen." + s) for s in r["seen"])] for r in rows],
        "levels": [_product_level(r, rows) for r in rows],
        "empty": t("none.products"),
    }]


def _profiles(mask):
    try:
        n = int(mask)
    except ValueError:
        return mask
    if n & 7 == 7 or n >= 2147483647:
        return t("all")
    return ", ".join(t("profile." + k) for bit, k in ((1, "domain"), (2, "private"), (4, "public"))
                     if n & bit)


def _firewall_groups(found):
    fws = found["firewalls"]
    levels = [_firewall_level(f, fws) for f in fws]
    if any(f["current"] != "" for f in fws):
        # Windows: three profiles, each with what it does by default.
        def action(v):
            return _flag(v, "allow", "block")
        state = {
            "title": t("fw.profiles"),
            "columns": [t("col.profile"), t("col.on"), t("col.inbound"), t("col.outbound"),
                        t("col.current")],
            "rows": [[t("profile." + f["name"]), _flag(f["on"], "on", "off"),
                      action(f["inbound"]), action(f["outbound"]), _flag(f["current"])]
                     for f in fws],
            "levels": levels, "empty": t("none.firewall"),
        }
    else:
        state = {
            "title": t("fw.firewalls"),
            "columns": [t("col.firewall"), t("col.on"), t("col.detail")],
            "rows": [[f["name"], _flag(f["on"], "on", "off"), f["inbound"]] for f in fws],
            "levels": levels, "empty": t("none.firewall"),
        }
    if found["raw"] or not found["rules"]:
        # Rules as the host's own tool prints them: there is no one shape for
        # ufw, firewalld, nftables and pf to be put into.
        rules = {
            "title": t("fw.rules", n=len(found["raw"])),
            "columns": [t("col.firewall"), t("col.where"), t("col.rule")],
            "rows": [[r["tool"], r["where"], r["text"]] for r in found["raw"]],
            "empty": t("none.rules"),
        }
    else:
        on = sum(1 for r in found["rules"] if r["on"] == "1")
        rules = {
            "title": t("fw.rules_on", n=len(found["rules"]), on=on),
            "columns": [t("col.rule"), t("col.dir"), t("col.action"), t("col.on"),
                        t("col.proto"), t("col.lports"), t("col.rports"), t("col.raddr"),
                        t("col.program"), t("col.profiles"), t("col.group")],
            "rows": [[r["name"], t("dir.in") if r["dir"] == "1" else t("dir.out"),
                      _flag(r["action"], "allow", "block"), _flag(r["on"]),
                      _PROTOCOL.get(r["proto"], r["proto"]) or t("any"),
                      r["lports"], r["rports"], r["raddr"], r["program"],
                      _profiles(r["profiles"]), r["group"]] for r in found["rules"]],
            "empty": t("none.rules"),
        }
    return [state, rules]


def _encryption_groups(found):
    vols = found["volumes"]
    windows = any(v["state"] for v in vols)

    def state(v):
        key = "conv." + v["state"]
        return "" if not v["state"] else v["state"] if t(key) == key else t(key)

    def method(v):
        if v["method"] == "zram":
            return t("zram")
        return _ENC_METHOD.get(v["method"], "" if v["method"] == "0" else v["method"]) if windows \
            else v["method"]

    cols = [t("col.volume"), t("col.encrypted")] + ([t("col.state")] if windows else []) \
        + [t("col.method")]
    return [{
        "title": "", "columns": cols,
        "rows": [[t("swap") if v["volume"] == "swap" else v["volume"], _flag(v["protected"])]
                 + ([state(v)] if windows else []) + [method(v)] for v in vols],
        "levels": [_volume_level(v) for v in vols],
        "empty": t("none.encryption"),
    }]


def _hardening_groups(found):
    rows = found["settings"]

    def value(s):
        if s["key"] in _WORDS or s["value"] not in ("0", "1", ""):
            return s["value"]
        return _flag(s["value"], "on", "off") or t("unknown")

    return [{
        "title": "",
        "columns": [t("col.setting"), t("col.value"), t("col.detail")],
        "rows": [[t("set." + s["key"]), value(s), s["detail"]] for s in rows],
        "levels": [_setting_level(s, rows) for s in rows],
        "empty": t("none.hardening"),
    }]


_GROUPS = {"products": _products_groups, "firewall": _firewall_groups,
           "encryption": _encryption_groups, "hardening": _hardening_groups}


def _count(found, part):
    return {"products": len(found["products"]),
            "firewall": len(found["rules"]) + len(found["raw"]),
            "encryption": len(found["volumes"]),
            "hardening": len(found["settings"])}[part]


def _read(hid, hostname, platform, token, base):
    """Ask one host how it is protected, and say how it ended. Runs on a
    thread of its own; touches only the log queue and the network."""
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        found, flags = _parse(stdout, platform)
        notes = []
        if not any(_protects(r) for r in found["products"]):
            # Nothing found is not nothing there: said as what it is.
            notes.append(t("note.no_product_win" if _os(platform) == "win" else "note.no_product"))
        if flags["no_fw"]:
            notes.append(t("note.no_fw"))
        if flags["fw_unknown"]:
            notes.append(t("note.fw_unknown"))
        if flags["enc_unknown"]:
            notes.append(t("note.enc_unknown"))
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        # What a script caught on the endpoint and reported here instead of
        # showing it there. Notes, not a failure: the rest is still good.
        notes.extend(flags["errors"])
        _log(f"crowdstrike-panel: {hostname} — {len(found['products'])} product(s), "
             f"{len(found['rules']) + len(found['raw'])} firewall rule(s)")
        return {"state": "done", "found": found, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """How one host is protected, read on request.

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
    # The table that was open stays open across a refresh.
    part = known.get("part", "")

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        done["part"] = part
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-security-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the protection of {hostname}")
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
        found = read["found"]
        flagged = _flagged(found)
        total = sum(flagged.values())
        if total:
            out["headline"] = t("host.flagged", n=total)
        elif not out["notes"]:
            # Only when nothing was left unanswered either: "nothing is marked"
            # above a note that no antivirus was found would be a lie.
            out["headline"] = t("host.clean")
        opened = read.get("part") if read.get("part") in PARTS else PARTS[0]
        # A table at a time, as Startup shows its kinds. A tab says how much is
        # in it, and how much of that is marked — so the one worth opening is
        # known before it is opened.
        out["tabs"] = [{
            "key": p,
            "title": f"{t('part.' + p)} · {_count(found, p)}"
                     + (f" ({t('part.marked', n=flagged[p])})" if flagged[p] else ""),
            "open": p == opened} for p in PARTS]
        out["tab_method"] = "security_part"
        out["groups"] = _GROUPS[opened](found)
        out["security"] = found
    return out


@m.method("security_part")
def security_part(params, host):
    """Show another of the tables: ``{"id", "key"}``. Nothing is read again."""
    hid = str(params.get("id") or "")
    with _lock:
        if hid in _reads:
            _reads[hid]["part"] = str(params.get("key") or "")
    if _host(hid) is None:
        return _panel(hid, "overview", host)
    return _panel(hid, "security", host)


_READERS["security"] = read_host
