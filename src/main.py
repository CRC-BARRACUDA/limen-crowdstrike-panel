"""crowdstrike-panel — everything about one fleet host, on one screen.

The other fleet modules each ask one question of every host: what is installed
everywhere, which interfaces everywhere. This asks every question of **one**
host, and lays the answers out the way a control panel does — a list of
sections down the side, one open at a time.

It owns no credentials and, by design, no RTR scripts. Auth and the host list
come from the ``crowdstrike`` capability; each live section is asked of the
fleet module that already knows how to read it (``crowdstrike.sysinfo``,
``crowdstrike.network``, …). Two copies of a parser drift apart; one does not.

Two kinds of answer
-------------------
* **What Falcon already knows** — hostname, OS, platform, serial, tags, whether
  the sensor is online. Instant, and there even when the host is offline, so the
  panel opens on it.
* **What the host says when asked** — over RTR, through the owning module. Live,
  only for an online host, slower, and recorded in Falcon's audit log. Asked for
  a section when it is opened, never all at once.

Only the Network section changes anything, and only on Apply: every change is
drafted first, listed, and sent after the user accepts a window naming each one.

Status
------
The host list, the panel and the section layout work. Overview is the inventory
record; System and Network are read live by crowdstrike-sysinfo and
crowdstrike-network. The other live sections say
which module provides them and whether it is installed, and are not wired to it
yet — see ``_LIVE`` and ``TODO`` below.

Methods
-------
  ui          -> the host list: fetch, then double-click a host
  fetch       -> load the inventory from ``crowdstrike``
  open_host   -> one host's panel, in a tab (the double-click target)
  section     -> the same panel with another section open
  panel       -> what the panel knows about a host, as JSON, for other modules

  Network changes — drafted, then applied together:
  iface_edit / iface_save        -> the edit form for an interface, and its Save
  iface_draft                    -> right-click: connect, disconnect, delete
  iface_add_form / iface_add     -> the form for a new interface, and its Save
  draft_discard / draft_clear    -> take back one drafted change, or all of them
  apply                          -> send the drafts (after Limen has asked)

  Console:
  console_run / console_clear    -> run the typed line on the host; forget the output
"""

# Each file registers its own methods on `m` when it is imported, and the
# sections put themselves into the panel the same way. Nothing imports this
# one: it runs as `__main__`, and a second import of it would be a second
# module.
import console  # noqa: F401
import files  # noqa: F401
import hosts  # noqa: F401
import net  # noqa: F401
from app import m


if __name__ == "__main__":
    m.run()
