"""crowdstrike-panel — everything about one fleet host, on one screen.

The fleet modules each ask one question of every host: what is installed
everywhere, which interfaces everywhere. This asks every question of **one**
host, and lays the answers out the way a control panel does — a list of
sections down the side, one open at a time.

It stands on its own, bar one thing: it owns no credentials. The Falcon token
and the host list come from the ``crowdstrike`` capability, and that is the
only other module it needs. What a section shows the panel reads itself, with
its own scripts and parsers — no fleet module has to be installed.

Two kinds of answer
-------------------
* **What Falcon already knows** — hostname, OS, platform, serial, tags, whether
  the sensor is online. Instant, and there even when the host is offline, so the
  panel opens on it.
* **What the host says when asked** — over RTR, with the panel's own scripts. Live,
  only for an online host, slower, and recorded in Falcon's audit log. Asked for
  a section when it is opened, never all at once.

Only the Network section changes anything, and only on Apply: every change is
drafted first, listed, and sent after the user accepts a window naming each one.

Status
------
The host list, the panel and the section layout work. Overview is the inventory
record; System, Network, Apps, Startup, Processes, Devices, Licences, Accounts
and Security are read live from the host, each by the folder of its name;
Console and Files work on it. Report is a window, not a section: the topics a
report is made of, when each was last read, and which go in.

Methods
-------
  ui          -> the host list: fetch, then double-click a host
  fetch       -> load the inventory from ``crowdstrike``
  open_host   -> one host's panel, in a tab (the double-click target)
  section     -> the same panel with another section open
  startup_family -> the Startup section with another kind of autostart open
  panel       -> what the panel knows about a host, as JSON, for other modules

  Network changes — drafted, then applied together:
  iface_edit / iface_save        -> the edit form for an interface, and its Save
  iface_draft                    -> right-click: connect, disconnect, delete
  iface_add_form / iface_add     -> the form for a new interface, and its Save
  draft_discard / draft_clear    -> take back one drafted change, or all of them
  apply                          -> send the drafts (after Limen has asked)

  Console:
  console_run / console_clear    -> run the typed line on the host; forget the output

  Report — the topics window:
  report_scan / report_scan_all  -> read one topic, or all of them in turn
  report_tick / report_include_all -> a box changed; tick every topic
  report_generate / report_cancel -> make the report (not yet); close the window
  report_poll                    -> the window asking again while a read runs
"""

# Each section is a folder — `net/`, `sysinfo/`, `console/`, `files/` — and
# what they share is beside this file. A file registers its own methods on `m`
# when it is imported, and a section puts itself into the panel the same way.
# Nothing imports this one: it runs as `__main__`, and a second import of it
# would be a second module.
import accounts.read  # noqa: F401
import autoruns.read  # noqa: F401
import console.view  # noqa: F401
import devices.read  # noqa: F401
import files.view  # noqa: F401
import hosts  # noqa: F401
import licenses.read  # noqa: F401
import net.view  # noqa: F401
import processes.read  # noqa: F401
import programs.read  # noqa: F401
import report.window  # noqa: F401
import security.read  # noqa: F401
import sysinfo.read  # noqa: F401
from app import m


if __name__ == "__main__":
    m.run()
