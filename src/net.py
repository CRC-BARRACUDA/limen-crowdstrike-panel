"""The Network section's changes: drafted one by one, sent together on Apply."""

from limen_sdk import (
    Button,
    Checkbox,
    Label,
    MenuItem,
    Row,
    Select,
    Table,
    Text,
    Window,
)
from app import CAP, _host, _sync_locale, m, t
from frame import _TOOLS, _ask, _panel
from widgets import _Act, _Locked, _with_notice


# --------------------------------------------------------------------------- #
# Changing a host's interfaces: drafts first, Apply after.
# --------------------------------------------------------------------------- #
# Nothing a user does in the Network section touches the host. Editing an
# interface, disconnecting it, deleting it, adding one: each becomes a draft,
# listed under the toolbar, which can be taken back. Apply sends the lot — after
# a window that lists every change and asks — and crowdstrike-network makes
# them in one RTR session and reads the host again.
#
# Checking is crowdstrike-network's: it knows what each platform can do, and it
# is what turns typed text into values a script can carry. The panel asks it as
# each change is drafted, so a mistyped address is caught in the form rather
# than at Apply.

NET = "crowdstrike.network"
_EDIT_FORM = "panel.iface_edit"
_ADD_FORM = "panel.iface_add"

# The drafted changes per host: [{"change": exact change, "said": in words}].
_drafts = {}
# What each open edit form was filled with, per (host, interface) — so Save
# sends only the fields that were changed, not every field the form shows.
_forms = {}


def _split(rid):
    """A row id is `<host id>|<interface>`: a row's own id is what a right-click
    sends, as `id`, in place of anything else called that."""
    hid, _, rest = str(rid or "").partition("|")
    return hid, rest


def _uplink(ifaces):
    """The interface this host reaches the network — and Falcon — through."""
    return next((name for name, r in ifaces.items() if r.get("up") and r.get("gateway")), None)


def _check(host, h, changes):
    """crowdstrike-network's word on drafted changes, nothing sent."""
    try:
        return host.call(NET, "check", {"platform": h.get("platform", ""),
                                        "changes": changes}) or {}
    except Exception as exc:  # noqa: BLE001 — a crowdstrike-network without `check`
        return {"ok": False, "error": t("panel.update_module", module="crowdstrike-network")
                + f" ({exc})"}


def _net_tools(h, answer):
    """The Network section's tools: Add, Apply, Discard, the drafts, and a menu
    on every interface row."""
    hid = h["id"]
    acts = answer["actions"]
    ifaces = {r["iface"]: r for r in answer.get("ifaces", [])}
    drafts = _drafts.get(hid, [])
    buttons, before = [], []
    if acts.get("add"):
        buttons.append(Button(t("net.add"), calls="iface_add_form", args={"id": hid}))
    if drafts:
        buttons.append(_Act(t("net.apply", n=len(drafts)), "apply", {"id": hid},
                            primary=True, confirm=_apply_confirm(h, drafts, ifaces)))
        buttons.append(_Act(t("net.discard_all"), "draft_clear", {"id": hid}))
        way_out = _uplink(ifaces)
        before += [
            Label(t("net.pending", n=len(drafts)), style="strong"),
            Table([t("net.col_change")],
                  [[("! " if _risky(d, way_out) else "") + d["said"]] for d in drafts],
                  row_ids=[f"{hid}|{i}" for i in range(len(drafts))],
                  menu=[MenuItem(t("net.discard"), capability=CAP, method="draft_discard")]),
        ]

    def rows(group):
        keys = group.get("keys") or []
        return {"row_ids": [f"{hid}|{k}" for k in keys],
                "row_menus": [_iface_menu(ifaces.get(k, {}), acts) for k in keys],
                # A double-click edits, as it opens a row everywhere else.
                "on_activate": (CAP, "iface_edit")}

    return {"buttons": buttons, "before": before, "rows": rows}


def _iface_menu(r, acts):
    """What a right-click on an interface offers. Each only drafts."""
    items = [MenuItem(t("net.edit"), capability=CAP, method="iface_edit")]
    if acts.get("toggle"):
        up = bool(r.get("up"))
        items.append(MenuItem(t("net.disconnect") if up else t("net.connect"),
                              capability=CAP, method="iface_draft",
                              args={"op": "disable" if up else "enable"}))
    # Only what was made can be unmade: a physical adapter comes back the next
    # time the machine looks for hardware, so deleting one is not offered.
    if acts.get("delete") and r.get("kind") == "virtual":
        items.append(MenuItem(t("net.delete"), capability=CAP, method="iface_draft",
                              args={"op": "delete"}))
    return items


def _risky(d, way_out):
    """A change that can take something away: disconnecting or deleting, or
    anything done to the interface the host is reached through."""
    c = d["change"]
    return c["op"] in ("disable", "delete") or (way_out is not None and c.get("iface") == way_out)


def _apply_confirm(h, drafts, ifaces):
    """The window Apply opens: every change, the ones that take something away
    marked, and — when the way out is among them — what that can cost."""
    way_out = _uplink(ifaces)
    lines = [("! " if _risky(d, way_out) else "• ") + d["said"] for d in drafts]
    if way_out and any(d["change"].get("iface") == way_out for d in drafts):
        lines += ["", t("net.uplink_warning", iface=way_out)]
    return {"title": t("net.apply_title", n=len(drafts), host=h.get("hostname", "")),
            "subject": "\n".join(lines),
            "confirm_label": t("net.apply_go"), "cancel_label": t("net.apply_back")}


def _known(h, host):
    """The last read of this host's interfaces, without starting another."""
    try:
        return _ask(host, NET, h, start=False)
    except Exception:  # noqa: BLE001
        return {}


def _as_typed(values):
    """Exact drafted values back into what a form or a check takes as typed."""
    out = {}
    for k, v in values.items():
        if k == "dns":
            out[k] = ", ".join(v)
        elif k == "metric":
            out[k] = "" if v is None else str(v)
        else:
            out[k] = v
    return out


def _drafted_edit(hid, iface):
    for d in _drafts.get(hid, []):
        if d["change"]["op"] == "edit" and d["change"].get("iface") == iface:
            return _as_typed(d["change"]["values"])
    return {}


@m.method("iface_edit")
def iface_edit(params, host):
    """The edit form for one interface, over the panel. Right-click > Edit, or a
    double-click on its row."""
    hid, iface = _split(params.get("id"))
    return _edit_form(hid, iface, host)


def _edit_form(hid, iface, host, error=""):
    _sync_locale()
    h = _host(hid)
    answer = _known(h, host) if h else {}
    r = next((x for x in answer.get("ifaces", []) if x.get("iface") == iface), None)
    if h is None or r is None:
        return _with_notice(_panel(hid, "network", host), "warning", t("form.gone"))
    can = answer.get("actions", {}).get("edit", [])
    was = _drafted_edit(hid, iface)
    # The saved settings, as Windows' Properties shows them: what netsh wrote,
    # and what the adapter uses once connected. What is in force can differ —
    # an unplugged adapter runs on DHCP's 169.254 stand-in whatever was set —
    # and a form filled from that would show a change as never made.
    if r.get("saved"):
        # Empty here means none — a saved gateway left blank is no gateway.
        v4 = (r.get("cfg_ipv4") or "").split()
        gws = (r.get("cfg_gateway") or "").split()
        servers = (r.get("cfg_dns") or "").split()
    else:
        # No saved settings to read (Linux, or an older crowdstrike-network):
        # what is in force is all there is.
        v4 = [a for a in (r.get("ipv4") or "").split() if ":" not in a]
        gws = [g for g in (r.get("gateway") or "").split() if ":" not in g]
        servers = [d for d in (r.get("dns") or "").split() if ":" not in d]
    shown, fields = {}, []
    # Each "from DHCP" box sits above the fields it stands for, as in Windows'
    # own dialog, and locks them while it is ticked: what they show then is what
    # DHCP gave, not something to type over.
    if "dhcp" in can:
        shown["dhcp"] = bool(was.get("dhcp", r.get("dhcp")))
        fields.append(Checkbox("net.dhcp", label=t("form.dhcp"), default=shown["dhcp"]))
    if "ipv4" in can:
        shown["ipv4"] = was.get("ipv4", v4[0] if v4 else "")
        fields.append(_Locked(Text("net.ipv4", label=t("form.ipv4"), placeholder="192.168.1.20/24",
                                   default=shown["ipv4"]), "net.dhcp" if "dhcp" in can else ""))
    if "gateway" in can:
        shown["gateway"] = was.get("gateway", gws[0] if gws else "")
        fields.append(_Locked(Text("net.gateway", label=t("form.gateway"), placeholder="192.168.1.1",
                                   default=shown["gateway"]), "net.dhcp" if "dhcp" in can else ""))
    if "dns_auto" in can:
        shown["dns_auto"] = bool(was.get("dns_auto", r.get("dns_auto")))
        fields.append(Checkbox("net.dns_auto", label=t("form.dns_auto"), default=shown["dns_auto"]))
    if "dns" in can:
        shown["dns"] = was.get("dns", ", ".join(servers))
        fields.append(_Locked(Text("net.dns", label=t("form.dns"), placeholder="1.1.1.1, 8.8.8.8",
                                   default=shown["dns"]), "net.dns_auto" if "dns_auto" in can else ""))
    if "metric" in can:
        shown["metric"] = was.get("metric", "" if r.get("auto_metric") else (r.get("metric") or ""))
        fields.append(Text("net.metric", label=t("form.metric"), placeholder=t("form.metric_auto"),
                           default=shown["metric"]))
    if "profile" in can:
        profile = was.get("profile", r.get("profile") or "")
        if profile in ("Private", "Public"):
            shown["profile"] = profile
            labels = [t("form.private"), t("form.public")]
            fields.append(Select("net.profile", labels, label=t("form.profile"),
                                 default=labels[0] if profile == "Private" else labels[1]))
        elif profile:
            # A domain network is the domain's to set; Windows will not let it be
            # made public or private by hand, so it is not offered.
            fields.append(Label(t("form.profile_fixed", p=profile), style="weak"))
    _forms[(hid, iface)] = shown

    widgets = [Label(iface, style="heading")]
    if r.get("up") and r.get("gateway"):
        widgets.append(Label(t("form.uplink"), style="weak"))
    # What the host itself has, apart from anything drafted: the fields below
    # start from a draft when there is one, and without this line a drafted
    # "from DHCP" reads as the host being on DHCP.
    on_host = _on_host(r, v4, gws, servers)
    if on_host:
        widgets.append(Label(on_host, style="weak"))
    if was:
        drafted = next((d["said"] for d in _drafts.get(hid, [])
                        if d["change"]["op"] == "edit" and d["change"].get("iface") == iface), "")
        widgets.append(Label(t("form.drafted", what=drafted), style="strong"))
        widgets.append(Row([_Act(t("form.drop_draft"), "draft_drop_edit",
                                 {"target": f"{hid}|{iface}"})]))
    if error:
        widgets.append(Label("! " + error, style="strong"))
    widgets += fields
    widgets.append(Label(t("form.draft_note"), style="weak"))
    widgets.append(Row([
        _Act(t("form.save"), "iface_save", {"target": f"{hid}|{iface}"}, primary=True),
        _Act(t("form.cancel"), dismiss=True),
    ]))
    spec = Window(t("form.title", iface=iface), widgets).to_spec()
    spec["modal"] = _EDIT_FORM
    return spec


def _on_host(r, v4, gws, servers):
    """One line saying how the interface is set on the host, from the read."""
    if not r.get("saved"):
        return ""
    addr = (t("form.host_dhcp") if r.get("dhcp")
            else t("form.host_fixed", ip=v4[0] if v4 else "—", gw=gws[0] if gws else "—"))
    dns = (t("form.host_dns_dhcp") if r.get("dns_auto")
           else t("form.host_dns", v=", ".join(servers) if servers else "—"))
    return t("form.host", addr=addr, dns=dns)


@m.method("draft_drop_edit")
def draft_drop_edit(params, host):
    """The edit form's "Discard this change": back to what the host has."""
    hid, iface = _split(params.get("target"))
    drafts = _drafts.get(hid, [])
    drafts[:] = [d for d in drafts
                 if not (d["change"]["op"] == "edit" and d["change"].get("iface") == iface)]
    return _edit_form(hid, iface, host)


@m.method("iface_save")
def iface_save(params, host):
    """The edit form's Save: what was changed in it becomes a draft."""
    hid, iface = _split(params.get("target"))
    h = _host(hid)
    shown = _forms.get((hid, iface))
    if h is None or shown is None:
        return _panel(hid, "network", host)
    profiles = {t("form.private"): "Private", t("form.public"): "Public"}
    given = {}
    for k, before in shown.items():
        if "net." + k not in params:
            continue
        v = params["net." + k]
        if isinstance(before, bool):
            v = v is True or str(v).lower() == "true"
        else:
            v = str(v if v is not None else "").strip()
            if k == "profile":
                v = profiles.get(v, v)
        if v != before:
            given[k] = v
    typed = {k: str(params.get("net." + k) or "").strip() for k in ("ipv4", "gateway", "dns")}
    for box, under in (("dhcp", ("ipv4", "gateway")), ("dns_auto", ("dns",))):
        if box not in shown:
            continue
        if given.get(box, shown[box]):
            # Ticked: that is where these come from now. What the locked fields
            # under it hold — what DHCP gave last time — is not sent.
            for k in under:
                given.pop(k, None)
        elif given.get(box) is False:
            # Unticked: leaving DHCP is fixing what the fields hold, changed or
            # not — the address it last gave becomes the fixed one, unless typed
            # over. Unticking is not a change of its own; the values are.
            given.pop(box)
            for k in under:
                given[k] = typed[k]
    if not given:
        return _with_notice(_panel(hid, "network", host), "info", t("form.nothing"))

    merged = _drafted_edit(hid, iface)
    # The newer choice wins where two cannot stand together.
    if "ipv4" in given:
        merged.pop("dhcp", None)
    if given.get("dhcp"):
        merged.pop("ipv4", None)
    if "dns" in given:
        merged.pop("dns_auto", None)
    if given.get("dns_auto"):
        merged.pop("dns", None)
    merged.update(given)
    res = _check(host, h, [{"op": "edit", "iface": iface, "values": merged}])
    if not res.get("ok"):
        return _edit_form(hid, iface, host, error=res.get("error", ""))
    drafts = _drafts.setdefault(hid, [])
    drafts[:] = [d for d in drafts
                 if not (d["change"]["op"] == "edit" and d["change"].get("iface") == iface)]
    drafts.append({"change": res["changes"][0], "said": res["said"][0]})
    _forms.pop((hid, iface), None)
    return _panel(hid, "network", host)


@m.method("iface_draft")
def iface_draft(params, host):
    """Right-click > Connect / Disconnect / Delete: drafted, not done."""
    hid, iface = _split(params.get("id"))
    op = params.get("op")
    h = _host(hid)
    if h is None:
        return _panel(hid, "network", host)
    res = _check(host, h, [{"op": op, "iface": iface}])
    if not res.get("ok"):
        return _with_notice(_panel(hid, "network", host), "error", res.get("error", ""))
    drafts = _drafts.setdefault(hid, [])
    if op in ("enable", "disable"):
        # One of the two per interface: the newer stands.
        drafts[:] = [d for d in drafts if not (d["change"].get("iface") == iface
                                               and d["change"]["op"] in ("enable", "disable"))]
    elif op == "delete":
        # Whatever else was drafted for it would be done to nothing.
        drafts[:] = [d for d in drafts if d["change"].get("iface") != iface]
    drafts.append({"change": res["changes"][0], "said": res["said"][0]})
    return _panel(hid, "network", host)


@m.method("iface_add_form")
def iface_add_form(params, host, error=""):
    """The form for a new interface: what kind, and its name."""
    _sync_locale()
    hid = params.get("id") or params.get("target") or ""
    h = _host(hid)
    kinds = (_known(h, host).get("actions") or {}).get("add", []) if h else []
    if not kinds:
        return _with_notice(_panel(hid, "network", host), "warning", t("form.gone"))
    labels = [t("form.kind_" + k) for k in kinds]
    widgets = [Label(t("form.add_title"), style="heading")]
    if error:
        widgets.append(Label("! " + error, style="strong"))
    widgets += [Select("net.kind", labels, label=t("form.kind"), default=labels[0]),
                Text("net.name", label=t("form.name"), placeholder=t("form.name_hint"))]
    if kinds == ["switch"]:
        widgets.append(Label(t("form.switch_note"), style="weak"))
    widgets.append(Label(t("form.draft_note"), style="weak"))
    widgets.append(Row([_Act(t("form.save"), "iface_add", {"target": hid}, primary=True),
                        _Act(t("form.cancel"), dismiss=True)]))
    spec = Window(t("form.add_title"), widgets).to_spec()
    spec["modal"] = _ADD_FORM
    return spec


@m.method("iface_add")
def iface_add(params, host):
    """The new-interface form's Save: the interface to create becomes a draft."""
    hid = params.get("target") or ""
    h = _host(hid)
    if h is None:
        return _panel(hid, "network", host)
    kinds = (_known(h, host).get("actions") or {}).get("add", [])
    by_label = {t("form.kind_" + k): k for k in kinds}
    kind = by_label.get(params.get("net.kind"), kinds[0] if kinds else "")
    res = _check(host, h, [{"op": "add", "kind": kind, "name": params.get("net.name", "")}])
    if not res.get("ok"):
        return iface_add_form({"id": hid}, host, error=res.get("error", ""))
    _drafts.setdefault(hid, []).append({"change": res["changes"][0], "said": res["said"][0]})
    return _panel(hid, "network", host)


@m.method("draft_discard")
def draft_discard(params, host):
    """Right-click > Discard, on a drafted change."""
    hid, at = _split(params.get("id"))
    drafts = _drafts.get(hid, [])
    if at.isdigit() and int(at) < len(drafts):
        drafts.pop(int(at))
    return _panel(hid, "network", host)


@m.method("draft_clear")
def draft_clear(params, host):
    """Discard every drafted change for this host."""
    _drafts.pop(params.get("id"), None)
    return _panel(params.get("id"), "network", host)


@m.method("apply")
def apply(params, host):
    """Send the drafts — after the window Apply opens has been accepted; Limen
    asks it, so this is only reached on yes."""
    hid = params.get("id")
    h = _host(hid)
    drafts = _drafts.get(hid) or []
    if h is None or not drafts:
        return _panel(hid, "network", host)
    try:
        res = host.call(NET, "change", {"id": hid, "hostname": h.get("hostname", ""),
                                        "platform": h.get("platform", ""),
                                        "changes": [d["change"] for d in drafts]}) or {}
    except Exception as exc:  # noqa: BLE001
        res = {"state": "failed", "error": str(exc)}
    if res.get("state") in ("invalid", "failed"):
        # Nothing was sent: the drafts stay, to be fixed or discarded.
        return _with_notice(_panel(hid, "network", host), "error", res.get("error", ""))
    _drafts.pop(hid, None)
    host.log(f"crowdstrike-panel: applying {len(drafts)} change(s) to {h.get('hostname')}")
    return _panel(hid, "network", host)


_TOOLS["network"] = _net_tools
