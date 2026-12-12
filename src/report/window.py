"""The report's topics: what has been read from a host, and what goes in.

A report is made of what the sections read, and nothing is read unless the
administrator asks for it. So before a report there is this window: every
section that reads the host, when it was last read, a Scan button for each and
a box to put it in the report. A report can only be made of topics that have
been read — a ticked topic that has not been is what keeps Generate grey.

The window reads nothing itself. Each topic is its section's own reader, asked
the way the section asks it; a topic scanned here is scanned there.
"""

import time

from limen_sdk import Button, Checkbox, Label, Row, Separator, Window
from app import CAP, SECTIONS, _host, _sync_locale, m, strings
from app import t as words
from frame import _WINDOWS, _ask, _panel, _shown

t = strings("locales/report")

# The pop-up's identity: the same one every time, so that each answer redraws
# the window where it stands rather than opening another over it.
WINDOW = "panel.report"

# The topics: every section read from the host, in the panel's order.
TOPICS = [key for key, src in SECTIONS if src == "host"]

# Per host: which topics are ticked (`None` until the window is first opened),
# the topics Scan All has still to start, and whether the window is open.
_state = {}


class _Spacer:
    """Pushes what follows it in a row to the right edge. Not in this SDK yet."""

    def to_spec(self):
        return {"kind": "spacer"}


def _of(hid):
    return _state.setdefault(hid, {"include": None, "queue": [], "open": False})


def _box(key):
    """The id of a topic's checkbox: what its state comes back under."""
    return "report.include." + key


def _statuses(h, host):
    """What each topic's reader says of host `h`, without starting anything."""
    out = {}
    for key in TOPICS:
        try:
            out[key] = _ask(host, key, h, start=False)
        except Exception as exc:  # noqa: BLE001
            out[key] = {"state": "failed", "error": str(exc)}
    return out


def _take_ticks(st, params):
    """What the boxes say, as the call carried them. Every call from the window
    carries all of them, so the module's picture is the screen's."""
    if st["include"] is None:
        return
    for key in TOPICS:
        if _box(key) in params:
            (st["include"].add if params[_box(key)] else st["include"].discard)(key)


def _advance(st, h, host, statuses):
    """Start the next topic Scan All is waiting to scan, once nothing is being
    read: one at a time, because every read is an RTR session on the same host.
    """
    if any(s.get("state") == "scanning" for s in statuses.values()):
        return
    while st["queue"]:
        key = st["queue"].pop(0)
        if not h.get("reachable") or statuses[key].get("state") == "unsupported":
            continue
        try:
            statuses[key] = _ask(host, key, h, refresh=True, start=True)
        except Exception as exc:  # noqa: BLE001
            statuses[key] = {"state": "failed", "error": str(exc)}
        if statuses[key].get("state") == "scanning":
            return


def _when(at):
    """When a read was taken: the time, and the day too when it was not today."""
    if not at:
        return ""
    then = time.localtime(at)
    same_day = time.strftime("%Y%m%d", then) == time.strftime("%Y%m%d")
    return time.strftime("%H:%M" if same_day else "%d.%m %H:%M", then)


def _says(key, status, st):
    """The words beside a topic: its last scan, or why there is none."""
    state = status.get("state")
    if state == "scanning":
        took = int(status.get("elapsed") or 0)
        return t("state.scanning_for", s=took) if took else t("state.scanning")
    if state == "unsupported":
        return t("state.unsupported")
    if key in st["queue"]:
        return t("state.queued")
    if state == "done":
        return _when(status.get("at")) or t("state.scanned")
    if state in ("failed", "skipped"):
        return t("state.failed")
    return t("state.none")


def _ready(st, statuses):
    """Whether a report can be made: something is ticked, and all of it is read.
    Returns that, and the ticked topics that are not."""
    ticked = [k for k in TOPICS if k in st["include"]]
    missing = [k for k in ticked if statuses[k].get("state") != "done"]
    return bool(ticked) and not missing, missing


def _window(hid, host, notice=None):
    """The window for host `hid`, as things stand now."""
    _sync_locale()
    h = _host(hid)
    if h is None:
        return _panel(hid, "overview", host)
    st = _of(hid)
    statuses = _statuses(h, host)
    if st["include"] is None:
        # First opened: what has been read is what a report would be made of.
        st["include"] = {k for k in TOPICS if statuses[k].get("state") == "done"}
    _advance(st, h, host, statuses)
    st["open"] = True

    online = bool(h.get("reachable"))
    busy = bool(st["queue"]) or any(s.get("state") == "scanning" for s in statuses.values())
    # One font, and every character of it as wide as the next: padding the
    # names to one length is what lines the times up into a column.
    wide = max(len(words("section." + k)) for k in TOPICS)

    widgets = [Label(t("intro"), style="weak")]
    if not online:
        widgets.append(Label("! " + t("offline"), style="weak"))
    for key in TOPICS:
        status = statuses[key]
        name = words("section." + key).ljust(wide)
        said = Label(_says(key, status, st), style="weak")
        if status.get("state") == "unsupported":
            # Not a topic for this kind of host: named, with nothing to press.
            st["include"].discard(key)
            widgets.append(Row([Label(name, style="weak"), said]))
            continue
        scanning = status.get("state") == "scanning" or key in st["queue"]
        widgets.append(Row([
            Checkbox(_box(key), label=name, default=key in st["include"],
                     on_change="report_tick", args={"id": hid}),
            said,
            _Spacer(),
            Button(t("scan"), calls="report_scan", args={"id": hid, "key": key},
                   enabled=online and not scanning),
        ]))

    ready, missing = _ready(st, statuses)
    widgets.append(Separator())
    if missing:
        widgets.append(Label(t("why.unscanned", names=", ".join(
            words("section." + k) for k in missing)), style="weak"))
    elif not ready:
        widgets.append(Label(t("why.none"), style="weak"))
    widgets.append(Row([
        Button(t("scan_all"), calls="report_scan_all", args={"id": hid},
               enabled=online and not busy),
        Button(t("include_all"), calls="report_include_all", args={"id": hid}),
        Button(t("generate"), calls="report_generate", args={"id": hid},
               primary=True, enabled=ready),
        Button(t("cancel"), calls="report_cancel", args={"id": hid}),
    ]))

    spec = Window(t("title", host=h.get("hostname", "")), widgets).to_spec()
    spec["modal"] = WINDOW
    spec["modal_width"] = 640
    if notice:
        spec["notice"] = notice
    if busy:
        # Something is being read: ask again shortly, and stop asking once
        # nothing is. Limen stops by itself when the window is closed.
        spec["auto"] = {"capability": CAP, "method": "report_poll",
                        "args": {"id": hid}, "every_ms": 700}
    return spec


def _back(hid, host, notice=None):
    """Close the window: the panel as it was, which is what takes a pop-up down."""
    st = _of(hid)
    st["open"] = False
    st["queue"] = []
    return _panel(hid, _shown.get(hid, "overview"), host, notice=notice)


def _open(params, host):
    """The Report entry of the section list: the window, over the open section."""
    hid = params.get("id")
    _of(hid)["queue"] = []
    return _window(hid, host)


_WINDOWS["report"] = _open


@m.method("report_tick")
def report_tick(params, host):
    """A box was ticked or cleared. The window again, with Generate as it now is."""
    hid = params.get("id")
    _take_ticks(_of(hid), params)
    return _window(hid, host)


@m.method("report_poll")
def report_poll(params, host):
    """The window's own "ask again" while something is being read."""
    hid = params.get("id")
    st = _of(hid)
    if not st["open"]:
        # Asked a moment before the window was closed, answered after.
        return _back(hid, host)
    _take_ticks(st, params)
    return _window(hid, host)


@m.method("report_scan")
def report_scan(params, host):
    """Read one topic from the host again."""
    hid, key = params.get("id"), params.get("key")
    st = _of(hid)
    _take_ticks(st, params)
    h = _host(hid)
    if h is not None and key in TOPICS and h.get("reachable"):
        try:
            _ask(host, key, h, refresh=True, start=True)
        except Exception as exc:  # noqa: BLE001
            host.log(f"crowdstrike-panel: report: {key} scan failed: {exc}")
    return _window(hid, host)


@m.method("report_scan_all")
def report_scan_all(params, host):
    """Read every topic again, one after another."""
    hid = params.get("id")
    st = _of(hid)
    _take_ticks(st, params)
    st["queue"] = list(TOPICS)
    return _window(hid, host)


@m.method("report_include_all")
def report_include_all(params, host):
    """Tick every topic. With one of them not read, Generate goes grey."""
    hid = params.get("id")
    st = _of(hid)
    if st["include"] is not None:
        st["include"] = set(TOPICS)
    return _window(hid, host)


@m.method("report_generate")
def report_generate(params, host):
    """Make the report of the ticked topics.

    Not yet: what a report contains is the next thing to be decided. For now
    this checks what the button's greyness already says — on what the module
    knows, not on what the screen sent — and names what would go in.
    """
    hid = params.get("id")
    st = _of(hid)
    _take_ticks(st, params)
    h = _host(hid)
    if h is None or st["include"] is None:
        return _back(hid, host)
    ready, missing = _ready(st, _statuses(h, host))
    if not ready:
        return _window(hid, host, notice={"level": "warning", "text": t(
            "why.unscanned" if missing else "why.none",
            names=", ".join(words("section." + k) for k in missing))})
    names = ", ".join(words("section." + k) for k in TOPICS if k in st["include"])
    return _back(hid, host, notice={"level": "info", "text": t("not_yet", names=names)})


@m.method("report_cancel")
def report_cancel(params, host):
    """Close the window. What is ticked is kept for the next time it is opened;
    a read already started goes on, and Scan All's remaining topics do not."""
    hid = params.get("id")
    _take_ticks(_of(hid), params)
    return _back(hid, host)
