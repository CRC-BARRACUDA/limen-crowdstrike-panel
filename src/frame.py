"""The panel itself: the section list, the open section, and the live sections."""

import time

from limen_sdk import Button, Label, Row, Separator, Table, Window
from app import CAP, SECTIONS, _SOURCE, _host, _sync_locale, t
from widgets import _Locked


# The section list down the left. The SDK is built into Limen, so having this
# class is the same thing as having a Limen that can draw it: on an older one
# the import fails and the panel falls back to a row of buttons across the top,
# rather than sending a screen the host cannot read.
try:
    from limen_sdk import Sidebar
except ImportError:  # Limen without the sidebar
    Sidebar = None

# What an entry of the section list needs that the panel does not require: an
# optional capability, from `[optional.capabilities]` in limen.toml. Limen
# draws such an entry as an offer while the capability is not loaded, and
# offers its module when the entry is picked — the panel is not called until
# the module is in.
_NEEDS = {"report": "report.build"}

# Whether this Limen knows what `needs` is. The SDK is Limen's own, so a
# Button that takes it is the sign; an older one is given the plain entry.
_OFFERS = "needs" in Button.__init__.__code__.co_varnames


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
    # A window is raised over a section, not opened in place of one.
    if _SOURCE[key] == "window":
        key = _shown.get(hid, "overview")
    _shown[hid] = key
    shown, polling, said = _body(h, key, host, refresh)
    body = [Label(t("section." + key), style="strong")] + shown

    if Sidebar is not None:
        # Every section is listed, including the ones with nothing to show yet:
        # those are only quieter, so the list never looks more complete than it
        # is. One id for every host, so folding the list away is a preference
        # about the panel rather than about one machine.
        widgets.append(Sidebar(
            "panel.sections",
            [_entry(k, src) for k, src in SECTIONS],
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
                   primary=(k == key),
                   **({"needs": _NEEDS[k]} if _OFFERS and k in _NEEDS else {}))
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


def _entry(key, src):
    """One entry of the section list: its key, its name, whether it is quiet —
    and what it needs, for the one that needs something."""
    if _OFFERS and key in _NEEDS:
        return {"key": key, "text": t("section." + key), "muted": not _answerable(src),
                "needs": _NEEDS[key]}
    return (key, t("section." + key), not _answerable(src))


def _answerable(src):
    """Whether a section has something to show: every one the panel answers
    does, a planned one does not."""
    return src is not None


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
    return _live(h, host, refresh, key)


# --------------------------------------------------------------------------- #
# Live sections: each asks the host itself.
# --------------------------------------------------------------------------- #
def _ask(host, key, h, refresh=False, start=None):
    """Section `key`'s reader, asked about host `h`.

    A reader answers at once: it starts the read on a thread and says
    `scanning` until it is `done`, `failed` or `skipped`, and keeps a finished
    read to answer from until a refresh.
    """
    return _READERS[key]({
        "id": h.get("id", ""),
        "hostname": h.get("hostname", ""),
        "platform": h.get("platform", ""),
        "refresh": refresh,
        # An offline host cannot be asked; what was read before still holds.
        "start": bool(h.get("reachable")) if start is None else start,
    }, host) or {}


def _live(h, host, refresh, key):
    """A live section: what its reader reads from the host.

    Nothing is read when the section is opened: it offers a Scan button, or
    shows what was read before, and reads the host only when Scan or Refresh is
    pressed. The read takes seconds, so that press
    starts it and the panel keeps asking until it is done; a read finished
    before is shown at once, with when it was taken — and for an offline host
    too, which cannot be asked again but was once.

    What comes back is drawn as it comes: a headline, notes, Windows' Device
    specifications where there are some, then each group as a title and a
    table — with the group's own columns, or the answer's, and the group's own
    line for when it has no rows. A section that can also change the host adds
    its tools on top (see `_TOOLS`).
    """
    hid = h.get("id", "")
    try:
        # Opening a section reads nothing: it shows what was read before, or
        # offers to. A read runs a script on the host and is written to
        # Falcon's audit log, so it happens when Scan or Refresh is pressed and
        # at no other time.
        answer = _ask(host, key, h, refresh, start=refresh and bool(h.get("reachable")))
    except Exception as exc:  # noqa: BLE001
        host.log(f"crowdstrike-panel: {key} read failed: {exc}")
        return [Label(t("panel.read_failed", err=str(exc)), style="weak")], False, None

    # What a set of changes did, said once, by the answer that follows them.
    notice = answer.get("outcome")
    again = Button(t("panel.refresh"), calls="section",
                   args={"id": hid, "key": key, "refresh": True},
                   enabled=bool(h.get("reachable")))
    state = answer.get("state")
    if state == "unsupported":
        # Not a section for this kind of host: said, with nothing to press.
        return [Label(answer.get("error", ""), style="weak")], False, notice
    if state == "none":
        if not h.get("reachable"):
            return [Label(t("panel.needs_online"), style="weak")], False, notice
        return [Row([Button(t("panel.scan"), calls="section", primary=True,
                            args={"id": hid, "key": key, "refresh": True})]),
                Label(t("panel.not_read"), style="weak")], False, notice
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
    if answer.get("tabs"):
        # A section with more than fits one table shows one kind at a time,
        # and these choose which: the reader says what there is and which is
        # open, and its own method changes it.
        widgets.append(Row([
            Button(tab["title"], calls=answer["tab_method"],
                   args={"id": hid, "key": tab["key"]}, primary=bool(tab.get("open")))
            for tab in answer["tabs"]]))
    heading = t("section." + key)
    for group in answer.get("groups", []):
        # A group named like the section (System's own "System") would say it
        # twice under a heading that already does.
        if group.get("title") and group["title"] != heading:
            widgets.append(Label(group["title"], style="strong"))
        if group.get("rows"):
            more = kit["rows"](group) if kit.get("rows") else {}
            table = Table(group.get("columns") or cols, group["rows"], **more)
            if any(group.get("levels") or []):
                # Rows the reader marks — "error" red, "warning" yellow — so the
                # eye finds them among hundreds. The Python SDK has no word for
                # it yet, so it goes into the spec here.
                table = _Locked(table, None, row_levels=group["levels"])
            widgets.append(table)
        elif group.get("empty"):
            widgets.append(Label(group["empty"], style="weak"))
    return widgets, False, notice


def _clock(at):
    """When a read was taken, as the time of day it was."""
    return time.strftime("%H:%M", time.localtime(at)) if at else "—"


# What reads each live section — the ones whose source in `SECTIONS` is
# "host" — from the host: `reader(params, host)`. Filled by the file that owns
# the section, as it is imported.
_READERS = {}


# Sections that can change the host, and the tools that offer it. Filled
# by the file that owns the section, as it is imported — so this file, which
# every section draws through, imports none of them.
_TOOLS = {}

# The sections the panel answers itself, over RTR, and what draws each: filled
# the same way.
_VIEWS = {}

# The entries of the section list that raise a window instead of opening a
# section, and what answers each with it: `window(params, host)`.
_WINDOWS = {}

# The section each host's panel was last drawn with, by device id: what a
# window is standing over, and what closing it goes back to.
_shown = {}
