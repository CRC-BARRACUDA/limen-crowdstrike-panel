"""One host's network interfaces, read over RTR, and the answer the panel draws."""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from net.can import actions_for
from net.parse import _parse
from net.scripts import MAX_ROWS_PER_HOST, _script_for
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one


# The strings of this section, as crowdstrike-network has them: its catalogs
# are copied to `locales/net/`.
t = strings("locales/net")

# The reads, by device id: `{"state", "at", "ifaces", "notes", ...}`. Written
# by the thread that reads a host and read by the screen, so always under
# `_lock`.
_reads = {}
_lock = threading.Lock()


# --------------------------------------------------------------------------- #
# One host's interfaces, in its own tab.
# --------------------------------------------------------------------------- #
def columns():
    """Column headings, in the current language. A function rather than a
    constant, which would freeze whichever language the module was imported in."""
    return [t("col.iface"), t("col.type"), t("col.state"), t("col.mac"),
            t("col.ipv4"), t("col.ipv6"), t("col.gateway"), t("col.dns")]


def _cells(r):
    return [r.get("iface", ""), r.get("kind", ""), r.get("state", ""),
            r.get("mac", ""), r.get("ipv4", ""), r.get("ipv6", ""),
            r.get("gateway", ""), r.get("dns", "")]


def _read(hid, hostname, platform, token, base, before=()):
    """Read one host's interfaces over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `ifaces` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own; touches only the log queue and the network.
    """
    try:
        stdout = _rtr_one(hid, list(before) + _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not rows:
            # Nothing to show. A machine with no interfaces at all does not
            # answer RTR, so this is a read that went wrong, and everything
            # known about how goes on the screen and into the log.
            if flags["stderr"]:
                notes.append(flags["stderr"])
            if not notes:
                notes.append(t("note.empty_legacy") if flags["legacy"] else t("note.empty"))
            # And what the host actually sent, word for word: with no row and
            # no error, it is the only evidence there is.
            said = " ⏎ ".join(ln.strip() for ln in (stdout or "").splitlines() if ln.strip())
            notes.append(t("note.answered", text=said[:400] or "—", n=len(stdout or "")))
            _log(f"crowdstrike-panel: {hostname} ({platform}) — no interface read; the host answered: {said[:600]}")
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} interface(s)")
        return {"state": "done", "ifaces": rows, "notes": notes,
                "changed": flags["changed"], "change_failed": flags["change_failed"]}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's interfaces, read on request.

    ``{"id", "hostname", "platform"}``, as the ``crowdstrike`` inventory gives
    them. ``"refresh": true`` reads the host again; ``"start": false`` only says
    what is already known, for a host that is offline and cannot be asked.

    Returns at once. A read takes seconds, so this starts it and answers
    ``{"state": "scanning", "elapsed": seconds}``; the caller asks again until it
    is ``done``, ``failed`` or ``skipped``. A finished read is kept, and answered
    from until a refresh — a failure too, so that a caller that polls does not
    start a new read on every frame of a screen that shows the error.

    A ``done`` answer is ready to show, in the language Limen is in: a
    ``headline``, and ``groups`` — the interfaces that are up, then the ones that
    are not — each with a ``title``, its ``columns`` and ``rows``, and the line to
    show instead when it has none (``empty``). ``at`` is when it was read, and
    ``ifaces`` holds every interface as data.
    """
    _sync_locale()
    _drain_log(host)
    hid = str(params.get("id") or "")
    if not hid:
        return {"state": "failed", "error": "no host id"}
    with _lock:
        known = dict(_reads.get(hid) or {})
        # What a set of changes did is said once: the first answer after it
        # carries it, and the screens after that do not say it again.
        if known.get("outcome") and not known.get("reported") and known["state"] != "scanning":
            _reads[hid]["reported"] = True
        else:
            known.pop("outcome", None)
    if known and (known["state"] == "scanning" or not params.get("refresh")):
        return _read_answer(known)
    if not params.get("start", True):
        return _read_answer(known) if known else {"state": "none"}

    # The token is fetched here, on the dispatch thread, as for a fleet scan.
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"crowdstrike-panel: auth failed: {exc}")
        return {"state": "failed", "error": str(exc)}
    hostname = params.get("hostname") or hid
    platform = params.get("platform") or ""
    with _lock:
        _reads[hid] = {"state": "scanning", "at": 0.0, "started": time.time(),
                       "platform": platform}

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        done["platform"] = platform
        done.pop("changed", None)
        done.pop("change_failed", None)
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-network-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the interfaces of {hostname}")
    return {"state": "scanning", "elapsed": 0}


def _read_answer(read):
    """What `read_host` says about a read, ready to show."""
    out = {
        "state": read["state"],
        "at": read.get("at", 0.0),
        "error": read.get("error", ""),
        "notes": list(read.get("notes", [])),
    }
    if read["state"] == "scanning":
        # How long it has been going, so a screen waiting on it can say so —
        # an RTR read takes tens of seconds, and a still screen reads as stuck.
        out["elapsed"] = int(time.time() - read.get("started", time.time()))
        if read.get("doing"):
            out["doing"] = read["doing"]
    if read.get("outcome"):
        out["outcome"] = {"level": read["outcome"]["level"], "text": read["outcome"]["text"]}
    if read["state"] == "done":
        ifaces = read["ifaces"]
        up = [_cells(r) for r in ifaces if r["up"]]
        down = [_cells(r) for r in ifaces if not r["up"]]
        # What can be changed on this host, so a caller offers only that.
        out["actions"] = actions_for(read.get("platform"))
        out["headline"] = t("host.summary", n=len(ifaces))
        # Up first: the shorter list, and the one carrying traffic. Down and
        # virtual interfaces are listed rather than dropped — one that should
        # not exist is a finding, and it cannot be one if it is never shown.
        out["groups"] = [
            {"title": t("host.up", n=len(up)), "columns": columns(), "rows": up,
             "empty": t("host.nothing_up"),
             "keys": [r["iface"] for r in ifaces if r["up"]]},
            {"title": t("host.notup", n=len(down)), "columns": columns(), "rows": down,
             "empty": t("host.everything_up"),
             "keys": [r["iface"] for r in ifaces if not r["up"]]},
        ]
        out["ifaces"] = [{k: r.get(k) for k in (
            "iface", "kind", "mac", "ipv4", "ipv6", "gateway", "dns", "state", "speed",
            "up", "profile", "metric", "auto_metric", "dhcp", "dns_auto",
            "saved", "cfg_ipv4", "cfg_gateway", "cfg_dns")} for r in ifaces]
    return out


_READERS["network"] = read_host
