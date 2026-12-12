"""The host list, and the methods that open a host's panel."""

from limen_sdk import Button, Label, Row, Separator, Table, Window
from app import CAP, SECTIONS, _SOURCE, _host, _hosts, _sync_locale, m, t
from frame import _WINDOWS, _answerable, _panel


# --------------------------------------------------------------------------- #
# Methods.
# --------------------------------------------------------------------------- #
@m.method("fetch")
def fetch(params, host):
    """Load the inventory from the crowdstrike module, online hosts first."""
    inv = host.call("crowdstrike", "hosts", {}) or {}
    if inv.get("error"):
        _hosts["rows"] = None
        _hosts["msg"] = t("msg.fetch_failed", err=inv["error"])
        return ui()
    # Online first: those are the hosts every section can answer for.
    rows = list(inv.get("accessible", [])) + list(inv.get("inaccessible", []))
    _hosts["rows"] = rows
    _hosts["msg"] = t("msg.hosts", n=len(rows), online=len(inv.get("accessible", [])))
    return ui()


@m.method("open_host")
def open_host(params, host):
    """One host's panel, opened on its Overview. The double-click target."""
    return _panel(params.get("id"), "overview", host)


@m.method("section")
def section(params, host):
    """The same host's panel, with another section open.

    Also what a live section's progress loop and its Refresh button call:
    ``"refresh": true`` asks the module behind the section to read the host
    again rather than answer from what it read before.
    """
    key = params.get("key")
    if key in _WINDOWS:
        # Not a section: a window, over whichever section is open.
        return _WINDOWS[key](params, host)
    return _panel(params.get("id"), key if key in _SOURCE else "overview", host,
                  refresh=bool(params.get("refresh")))


@m.method("panel")
def panel(params, host):
    """What the panel knows about one host, as data, for other modules.

    ``{"id": "<device id>"}``. For now the inventory record and, per section,
    where its answer comes from and whether anything answers it yet — the same
    thing the screen shows, without the screen.
    """
    h = _host(params.get("id"))
    if h is None:
        return {"error": "unknown host — fetch the inventory first"}
    return {
        "host": h,
        "sections": [
            {"key": key, "source": src, "available": _answerable(src)}
            for key, src in SECTIONS
        ],
    }


@m.ui
def ui():
    _sync_locale()
    widgets = [
        Label(t("ui.title"), style="heading"),
        Label(t("ui.subtitle"), style="weak"),
        Row([Button(t("ui.fetch_hosts"), calls="fetch",
                    primary=_hosts["rows"] is None)]),
    ]
    if _hosts["msg"]:
        widgets.append(Label(_hosts["msg"], style="weak"))

    rows = _hosts["rows"]
    if rows is not None:
        widgets.append(Separator())
        if not rows:
            widgets.append(Label(t("ui.no_hosts"), style="weak"))
        else:
            widgets.append(Label(t("ui.pick"), style="strong"))
            widgets.append(Table(
                [t("col.host"), t("col.os"), t("col.sensor"), t("col.tags")],
                [[h.get("hostname", "?"), h.get("os", ""),
                  t("panel.online") if h.get("reachable") else t("panel.offline"),
                  h.get("tags", "")] for h in rows],
                row_ids=[h.get("id", "") for h in rows],
                on_activate=(CAP, "open_host"),
            ))
    return Window(t("ui.title"), widgets).to_spec()
