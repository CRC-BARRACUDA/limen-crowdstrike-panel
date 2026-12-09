"""What the panel can change on a host's interfaces, per platform."""

from runscript import _SCRIPTS


# What a change may touch, per platform. macOS is read but not changed.
_EDIT_FIELDS = {
    "win": ("ipv4", "dhcp", "gateway", "dns", "dns_auto", "metric", "profile"),
    "linux": ("ipv4", "gateway", "dns", "metric"),
}
# What can be created. Windows has one built-in way to make an interface, a
# Hyper-V internal switch (its vEthernet adapter); no supported way to make a
# bridge. Linux makes both a bridge and a plain virtual (dummy) interface.
_ADD_KINDS = {"win": ("switch",), "linux": ("bridge", "dummy")}


def _family(platform):
    p = (platform or "").strip().lower()
    return next((kind for prefix, kind in _SCRIPTS if p.startswith(prefix)), None)


def actions_for(platform):
    """What can be changed on a host of this platform. Empty on macOS."""
    fam = _family(platform)
    if fam not in _EDIT_FIELDS:
        return {}
    return {"edit": list(_EDIT_FIELDS[fam]), "toggle": True, "delete": True,
            "add": list(_ADD_KINDS[fam])}
