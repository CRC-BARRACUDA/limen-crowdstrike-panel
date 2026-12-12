"""The module object, its strings, the sections, and the hosts as last fetched."""

import os

from limen_sdk import Catalog, Module



# The module's own strings, in `locales/` beside `src/`. `host.locale()` is asked per render rather than
# once at start: the language is the application's setting and can change
# while the module is running.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAT = Catalog.from_dir(_ROOT, ("en", "uk"))
_lang = {"code": "en"}


def t(key, **args):
    """Translate for the language the host last reported."""
    return CAT.tr(_lang["code"], key, **args)


def strings(subdir):
    """A `t` for the strings kept in `subdir`, in the language the host last
    reported — for a section that brings its own catalogs."""
    cat = Catalog.from_dir(_ROOT, ("en", "uk"), subdir=subdir)

    def tr(key, **args):
        return cat.tr(_lang["code"], key, **args)
    return tr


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
#   "host" — the host itself, asked over RTR with a script of the panel's own
#     and read by the panel's own parser. Live, and only for an online host.
#   "rtr" — a section that works on the host as the user drives it.
#   "window" — not a section but a window: picking it leaves the open section
#     where it is and raises a pop-up over it.
#   None — planned, and not yet answered by anything. Listed rather than left
#     out, so the panel never looks complete when it is not.
SECTIONS = [
    ("overview", "inventory"),
    ("system", "host"),
    ("network", "host"),
    ("apps", "host"),
    ("startup", "host"),
    ("processes", "host"),
    ("devices", "host"),
    # Windows hosts only, for now: any other is told so, and not asked.
    ("licenses", "host"),
    ("accounts", "host"),
    # What the host says of its own protection. What Falcon says of it —
    # policies, containment, sensor, detections — is not asked yet.
    ("security", "host"),
    # Answered by the panel itself: commands typed in it run on the host.
    ("console", "rtr"),
    # Two panes, this PC and the host: the screen is the panel's, what each
    # pane lists and what copy and delete do are `files_op`'s.
    ("files", "rtr"),
    # The topics of a report: what has been read, and what goes in.
    ("report", "window"),
]
_SOURCE = dict(SECTIONS)

# The panel depends on one module, `crowdstrike`, for the Falcon token and the
# host list. Everything a section shows, the panel reads itself: each live
# section is a folder of its own beside this file — `sysinfo`, `net`,
# `programs`, `autoruns`, `processes`, `devices`, `licenses`, `accounts`,
# `security` — with
# its scripts beside its reader.
#
# TODO(batching): each live section opens an RTR session of its own, and
# opening one is the slow part. Both sets of scripts are the panel's now, so
# every open section's passes can go over a *single* session, the output split
# on markers and each part handed to its parser.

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
