"""The module object, its strings, the sections, and the hosts as last fetched."""

import os

from limen_sdk import Catalog, Module



# The module's own strings, in `locales/` beside `src/`. `host.locale()` is asked per render rather than
# once at start: the language is the application's setting and can change
# while the module is running.
CAT = Catalog.from_dir(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ("en", "uk"))
_lang = {"code": "en"}


def t(key, **args):
    """Translate for the language the host last reported."""
    return CAT.tr(_lang["code"], key, **args)


def _sync_locale():
    """Re-read the host's language before drawing.

    Asked each time rather than once at start, because it is the
    application's setting and the user can change it while the module is
    open. One round-trip per render, which is what the other modules do too.
    """
    try:
        _lang["code"] = m.host.locale()
    except Exception:  # noqa: BLE001
        pass  # keep the last language rather than failing to draw


CAP = "crowdstrike.panel"
m = Module("crowdstrike-panel", [CAP])

# --------------------------------------------------------------------------- #
# The sections, in the order the side list shows them.
# --------------------------------------------------------------------------- #
# Each is answered by `source`:
#
#   "inventory" — the Falcon record the host list already holds. Always there.
#   a capability — the fleet module that owns that question. Optional: when it
#     is not installed the section says which module to add, rather than
#     vanishing, so the panel never looks complete when it is not.
#   None — planned, and not yet answered by anything.
SECTIONS = [
    ("overview", "inventory"),
    ("system", "crowdstrike.sysinfo"),
    ("network", "crowdstrike.network"),
    ("apps", "crowdstrike.programs"),
    ("startup", "crowdstrike.autoruns"),
    ("processes", "crowdstrike.processes"),
    ("devices", "crowdstrike.devices"),
    ("licenses", "crowdstrike.ms-licenses"),
    # Answered by the Falcon API directly: policies, containment, sensor version,
    # recent detections. Nothing in the fleet modules covers it.
    ("security", None),
    # New RTR questions: local users and admins and their last logons; installed
    # updates and patch level.
    ("accounts", None),
    ("updates", None),
    # Answered by the panel itself: commands typed in it run on the host.
    ("console", "rtr"),
    # Two panes, this PC and the host: the screen is the panel's, what each
    # pane lists and what copy and delete do are `files_op`'s.
    ("files", "rtr"),
]
_SOURCE = dict(SECTIONS)

# Live sections ask the fleet module that owns them about one host, through its
# `read_host` — which reads it on its own and is polled until done. System and
# Network are wired (see `_LIVE` below).
#
# TODO(batching): once several sections are live, opening a session per
# section is the slow part. The plan is two small capability methods on every
# fleet module, beside their fleet screens:
#
#   script_for {"platform": "Windows"}  -> the RTR script it would run
#   parse      {"stdout": "...", ...}   -> its facts, as data
#
# so that the panel can put every open section's script into a *single* RTR
# session — opening one is the slow part — split the output on markers, and hand
# each part back to the module that wrote it. Every parser still lives in exactly
# one place.

# --------------------------------------------------------------------------- #
# State.
# --------------------------------------------------------------------------- #
# The inventory as last fetched: `None` until it has been, a list after.
_hosts = {"rows": None, "msg": ""}


def _host(hid):
    """The fetched host with device id `hid`, or None."""
    for h in _hosts["rows"] or []:
        if h.get("id") == hid:
            return h
    return None
