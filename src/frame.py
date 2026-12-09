"""The panel itself: the section list, the open section, and the live sections."""

import time

from limen_sdk import Button, Label, Row, Separator, Table, Window
from app import CAP, SECTIONS, _SOURCE, _host, _sync_locale, t


# The section list down the left. The SDK is built into Limen, so having this
# class is the same thing as having a Limen that can draw it: on an older one
# the import fails and the panel falls back to a row of buttons across the top,
# rather than sending a screen the host cannot read.
try:
    from limen_sdk import Sidebar
except ImportError:  # Limen without the sidebar
    Sidebar = None


# --------------------------------------------------------------------------- #
# The screens.
# --------------------------------------------------------------------------- #
def _panel(hid, key, host, refresh=False, notice=None):
    """The panel for host `hid` with section `key` open — with a notice to raise,
    when there is one to say."""
    _sync_locale()
    h = _host(hid)
    if h is None:
        return Window(t("ui.title"), [
            Label(t("panel.unknown"), style="weak"),
        ]).to_spec()

    # No header above the sections: the tab is already named after the host,
    # and its OS and whether it is online are the first rows of the Overview —
    # a heading saying them again only pushes every section down the screen.
    widgets = []
    shown, polling, said = _body(h, key, host, refresh)
    body = [Label(t("section." + key), style="strong")] + shown

    if Sidebar is not None:
        # Every section is listed, including the ones with nothing to show yet:
        # those are only quieter, so the list never looks more complete than it
        # is. One id for every host, so folding the list away is a preference
        # about the panel rather than about one machine.
        have = set(host.capabilities())
        widgets.append(Sidebar(
            "panel.sections",
            [(k, t("section." + k), not _answerable(src, have)) for k, src in SECTIONS],
            selected=key,
            calls="section",
            args={"id": hid},
            body=body,
        ))
    else:
        # An older Limen: the same sections as a row of buttons, the open one
        # filled, and its content underneath.
        widgets.append(Row([
            Button(t("section." + k), calls="section", args={"id": hid, "key": k},
                   primary=(k == key))
            for k, _ in SECTIONS
        ]))
        widgets.append(Separator())
        widgets.extend(body)
    spec = Window(h.get("hostname", t("ui.title")), widgets).to_spec()
    # How Limen asks for this screen again, as it stands, when the language
    # changes. The panel opens in a tab of its own, and such a tab is left as it
    # is unless its screen says how to redraw it: asking again by repeating the
    # last call could repeat a Refresh. This call is only a look.
    spec["redraw"] = {"capability": CAP, "method": "section",
                      "args": {"id": hid, "key": key}}
    if notice or said:
        spec["notice"] = notice or said
    if polling:
        # The section is being read: ask again shortly, and stop asking the
        # moment it has an answer — that is what ends the loop. Not as fast as
        # possible: a read takes seconds, and every ask is a round trip to the
        # module behind the section.
        spec["auto"] = {"capability": CAP, "method": "section",
                        "args": {"id": hid, "key": key}, "every_ms": 700}
    return spec


def _answerable(src, have):
    """Whether a section has something to show: the inventory always does, a
    fleet module's section only when that module is installed."""
    return src in ("inventory", "rtr") or (src is not None and src in have)


def _body(h, key, host, refresh=False):
    """What the open section shows, whether it is still being read, and a notice
    to raise with it (or None)."""
    src = _SOURCE[key]
    if src == "inventory":
        fields = [
            ("hostname", h.get("hostname", "")),
            ("os", h.get("os", "")),
            ("platform", h.get("platform", "")),
            ("serial", h.get("serial", "")),
            ("tags", h.get("tags", "")),
            ("sensor", t("panel.online") if h.get("reachable") else t("panel.offline")),
            ("device_id", h.get("id", "")),
        ]
        return [Table([t("col.item"), t("col.value")],
                      [[t("field." + k), v or "—"] for k, v in fields])], False, None
    if src == "rtr":
        return _VIEWS[key](h, host)
    if src is None:
        return [Label(t("panel.planned"), style="weak")], False, None
    if not host.has_capability(src):
        return [Label(t("panel.missing", module=src.replace(".", "-")), style="weak")], False, None
    if key in _LIVE:
        return _live(h, host, refresh, key, src)
    if not h.get("reachable"):
        # Live sections ask the host itself, which an offline sensor cannot hear.
        return [Label(t("panel.needs_online"), style="weak")], False, None
    return [Label(t("panel.not_wired", module=src.replace(".", "-")), style="weak")], False, None


# --------------------------------------------------------------------------- #
# Live sections: each asks the fleet module that owns it.
# --------------------------------------------------------------------------- #
def _ask(host, cap, h, refresh=False, start=None):
    """The module behind a section, asked about host `h` through `read_host`."""
    return host.call(cap, "read_host", {
        "id": h.get("id", ""),
        "hostname": h.get("hostname", ""),
        "platform": h.get("platform", ""),
        "refresh": refresh,
        # An offline host cannot be asked; what was read before still holds.
        "start": bool(h.get("reachable")) if start is None else start,
    }) or {}


def _live(h, host, refresh, key, cap):
    """A live section: what the fleet module behind it reads from the host.

    Asked of the module that already reads it for its fleet screen, one host at
    a time, through its `read_host`. The read takes seconds, so the first ask
    starts it and the panel keeps asking until it is done; a read finished
    before is shown at once, with when it was taken — and for an offline host
    too, which cannot be asked again but was once.

    What comes back is drawn as it comes: a headline, notes, Windows' Device
    specifications where there are some, then each group as a title and a
    table — with the group's own columns, or the answer's, and the group's own
    line for when it has no rows. A section whose module can also change the
    host adds its tools on top (see `_TOOLS`).
    """
    hid = h.get("id", "")
    module = cap.replace(".", "-")
    try:
        answer = _ask(host, cap, h, refresh)
    except Exception as exc:  # noqa: BLE001 — a module too old to have read_host
        host.log(f"crowdstrike-panel: {key} read failed: {exc}")
        return [Label(t("panel.update_module", module=module), style="weak")], False, None

    # What a set of changes did, said once, by the answer that follows them.
    notice = answer.get("outcome")
    again = Button(t("panel.refresh"), calls="section",
                   args={"id": hid, "key": key, "refresh": True},
                   enabled=bool(h.get("reachable")))
    state = answer.get("state")
    if state == "none":
        return [Label(t("panel.needs_online"), style="weak")], False, notice
    if state == "scanning":
        took = int(answer.get("elapsed") or 0)
        word = "applying" if answer.get("doing") == "change" else "reading"
        return [Label(t(f"panel.{word}_for", s=took) if took else t(f"panel.{word}"),
                      style="weak")], True, notice
    if state != "done":
        return [Label(t("panel.read_failed", err=answer.get("error") or state),
                      style="weak"), Row([again])], False, notice

    tools = _TOOLS.get(key)
    kit = (tools(h, answer) if tools and h.get("reachable") and answer.get("actions")
           else {})
    widgets = [Row([again] + kit.get("buttons", [])
                   + [Label(t("panel.read_at", at=_clock(answer.get("at"))), style="weak")])]
    widgets += kit.get("before", [])
    if answer.get("headline"):
        widgets.append(Label(answer["headline"], style="weak"))
    for note in answer.get("notes", []):
        widgets.append(Label("! " + note, style="weak"))
    cols = answer.get("columns") or [t("col.item"), t("col.value")]
    specs = answer.get("specs") or {}
    if specs.get("rows"):
        # A Windows host: the lines Settings shows under Device specifications,
        # first — what most people open System to find — and the detail after.
        widgets.append(Label(specs.get("title", ""), style="strong"))
        widgets.append(Table(cols, specs["rows"]))
    heading = t("section." + key)
    for group in answer.get("groups", []):
        # A group named like the section (System's own "System") would say it
        # twice under a heading that already does.
        if group.get("title") and group["title"] != heading:
            widgets.append(Label(group["title"], style="strong"))
        if group.get("rows"):
            more = kit["rows"](group) if kit.get("rows") else {}
            widgets.append(Table(group.get("columns") or cols, group["rows"], **more))
        elif group.get("empty"):
            widgets.append(Label(group["empty"], style="weak"))
    return widgets, False, notice


def _clock(at):
    """When a read was taken, as the time of day it was."""
    return time.strftime("%H:%M", time.localtime(at)) if at else "—"


# Sections wired to the module that answers them — whose `read_host` reads one
# host for that section (its capability is the section's source in `SECTIONS`).
# A section that is not here says which module answers it and that it is not
# wired yet.
_LIVE = ("system", "network")


# Sections whose module can change the host, and the tools that offer it. Filled
# by the file that owns the section, as it is imported — so this file, which
# every section draws through, imports none of them.
_TOOLS = {}

# The sections the panel answers itself, over RTR, and what draws each: filled
# the same way.
_VIEWS = {}
