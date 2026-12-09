"""What a host is — system, OS, hardware — read over RTR, and the answer the panel draws."""

import threading
import time

from app import _sync_locale, strings
from frame import _READERS
from rtr import _auth
from runscript import _UnknownOS, _drain_log, _log, _rtr_one
from sysinfo.scripts import MAX_ROWS_PER_HOST, _script_for


# The strings of this section, as crowdstrike-sysinfo has them: its catalogs
# are copied to `locales/sysinfo/`.
t = strings("locales/sysinfo")

# The reads, by device id: `{"state", "at", "facts", "notes"}`. Written by the
# thread that reads a host and read by the screen, so always under `_lock`.
_reads = {}
_lock = threading.Lock()


def _parse(stdout, hostname, host_id):
    """One host's stdout into facts, plus what the metadata lines said.

    A fact is `section | item | value` — not a list of like things, as the other
    fleet modules return, because this answers "what is this machine" rather than
    "what does it have many of". The order is kept as the host reported it: the
    script emits each section in the order somebody reads them, and sorting would
    only scatter that.
    """
    rows, flags = [], {"truncated": False, "error": "", "no_dmi": False}
    for line in (stdout or "").splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        if line.startswith("#"):
            if line == "#begin":
                pass  # only proves the script ran; `_rtr_one` already checked
            elif line == "#truncated":
                flags["truncated"] = True
            elif line == "#no-dmi":
                flags["no_dmi"] = True
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        # The value is last and may contain a separator of its own (a part number
        # or a path), so the split is bounded and the remainder kept whole.
        parts = line.split("|", 2)
        if len(parts) < 3:
            continue
        section, item, value = (p.strip() for p in parts)
        if not item or not value:
            continue
        rows.append({
            "host": hostname,
            "host_id": host_id,
            "section": section or "other",
            "item": item,
            "value": value,
        })
    return rows, flags


_GIB = 1024 ** 3


# Win32_Processor.Architecture, as Settings names it.
_ARCH = {"0": "x86", "5": "ARM", "9": "x64", "12": "ARM64"}


def _device_specs(rows):
    """Windows' "Device specifications", from the host's `about` facts.

    The lines Settings > System > About shows, in its order and formatted the
    way it formats them — the clock speed truncated rather than rounded, so the
    number matches the one on the machine's own screen; installed memory with
    the usable amount beside it when they differ; storage as used of total
    across the fixed drives. Empty for a host that sent no `about` facts, which
    is every host that is not Windows.

    Pen and touch are known only as present or not: whether a digitizer is
    there is read from the device list, and how many touch points it takes is
    not something the device list says.
    """
    about = {}
    gpus = []
    for r in rows:
        if r["section"] != "about":
            continue
        if r["item"] == "gpu":
            gpus.append(r["value"])
        else:
            about.setdefault(r["item"], r["value"])
    if not about and not gpus:
        return []

    def num(text):
        try:
            return float(text)
        except (TypeError, ValueError):
            return 0.0

    def dec(x, places):
        return f"{x:.{places}f}".replace(".", t("spec.decimal"))

    out = []
    if about.get("name"):
        out.append([t("spec.name"), about["name"]])
    if about.get("cpu"):
        mhz = num(about.get("cpu_mhz"))
        cpu = about["cpu"].strip()
        if mhz:
            # Truncated to two places, as Settings shows it: 2895 MHz is 2.89.
            cpu += " (" + t("spec.ghz", n=dec(int(mhz / 10) / 100, 2)) + ")"
        out.append([t("spec.processor"), cpu])
    installed = num(about.get("ram_installed")) / _GIB
    usable = num(about.get("ram_usable")) / _GIB
    if installed or usable:
        if installed and usable and installed - usable >= 0.05:
            ram = t("spec.ram_usable", installed=dec(installed, 1), usable=dec(usable, 1))
        else:
            ram = t("spec.gb", n=dec(installed or usable, 1))
        out.append([t("spec.ram"), ram])
    if gpus:
        out.append([t("spec.gpu"), ", ".join(gpus)])
    size = num(about.get("disk_size"))
    if size:
        used = size - num(about.get("disk_free"))
        out.append([t("spec.storage"), t("spec.storage_used",
                                         used=round(used / _GIB), total=round(size / _GIB))])
    if about.get("device_id"):
        out.append([t("spec.device_id"), about["device_id"].strip("{} ").upper()])
    if about.get("product_id"):
        out.append([t("spec.product_id"), about["product_id"]])
    if about.get("os64"):
        bits = "64" if about["os64"].strip().lower() == "true" else "32"
        arch = _ARCH.get(about.get("cpu_arch", "").strip())
        out.append([t("spec.system_type"),
                    t("spec.system_type_cpu", bits=bits, arch=arch) if arch
                    else t("spec.system_type_os", bits=bits)])
    if "touch" in about or "pen" in about:
        touch, pen = num(about.get("touch")) > 0, num(about.get("pen")) > 0
        out.append([t("spec.pen"), t("spec.pen_touch" if touch and pen else
                                     "spec.touch_only" if touch else
                                     "spec.pen_only" if pen else "spec.no_pen")])
    return out


def _headline(rows):
    """The one-line answer, before the detail.

    Model, OS and serial is what identifies a machine, and having to read three
    sections for it would make the common case the slow one.
    """
    head = facts_of(rows)
    return "   ·   ".join(v for v in [
        head.get("model"), head.get("os"), head.get("cpu"), head.get("memory"),
        f"SN {head['serial']}" if head.get("serial") else None,
    ] if v)


def facts_of(rows):
    """The headline facts, by the names another module would ask for.

    A fleet-wide question is almost never "give me every line"; it is "what OS",
    "what serial", "how much memory". Those are picked out here so a caller does
    not have to know which section each lives in, or that Windows calls a serial
    number one thing and DMI another.
    """
    want = {
        ("system", "Serial number"): "serial",
        ("system", "Manufacturer"): "manufacturer",
        ("system", "Model"): "model",
        ("os", "Name"): "os",
        ("os", "Version"): "os_version",
        ("os", "Kernel"): "kernel",
        ("cpu", "Model"): "cpu",
        ("memory", "Total"): "memory",
        ("system", "Memory installed"): "memory",
    }
    out = {}
    for r in rows:
        key = want.get((r["section"], r["item"]))
        # First wins: Windows reports memory under `system`, Linux under
        # `memory`, and a host that somehow reports both keeps the first.
        if key and key not in out:
            out[key] = r["value"]
    return out


# --------------------------------------------------------------------------- #
# One host's facts, in its own tab.
# --------------------------------------------------------------------------- #
def columns():
    """Column headings, in the current language."""
    return [t("col.item"), t("col.value")]


# The order sections are shown in — what somebody identifying a machine reads
# first, not alphabetical. Anything the scripts add that is not listed here still
# appears, after these.
SECTION_ORDER = ["system", "os", "cpu", "memory", "disk", "display", "firmware"]


def section_title(section):
    """A section heading, translated. A section the scripts add that has no
    heading of its own falls back to its own name, title-cased."""
    key = "section." + section
    shown = t(key)
    return section.title() if shown == key else shown


def _sections(rows):
    """Group facts by section, in reading order."""
    out = {}
    for r in rows:
        # The raw values behind Device specifications: shown formatted, by
        # `_device_specs`, and never as a table of their own.
        if r["section"] == "about":
            continue
        out.setdefault(r["section"], []).append(r)
    order = [s for s in SECTION_ORDER if s in out]
    order += sorted(s for s in out if s not in SECTION_ORDER)
    return [(s, out[s]) for s in order]


def _read(hid, hostname, platform, token, base):
    """Read one host over RTR, and say how it ended.

    Returns the fields of a finished read: `state`, with `facts` and `notes`
    when it is `done`, or `error` when it is not. Runs on a thread of its own; touches only the log queue and the network.
    """
    try:
        stdout = _rtr_one(hid, _script_for(platform), token, base)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["no_dmi"]:
            notes.append(t("note.no_dmi"))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not rows and not notes:
            notes.append(t("note.empty"))
        _log(f"crowdstrike-panel: {hostname} — {len(rows)} fact(s)")
        return {"state": "done", "facts": rows, "notes": notes}
    except _UnknownOS as exc:
        _log(f"crowdstrike-panel: {hostname} skipped — {exc}")
        return {"state": "skipped", "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        _log(f"crowdstrike-panel: {hostname} failed — {exc}")
        return {"state": "failed", "error": str(exc)}


def read_host(params, host):
    """One host's system info, read on request.

    ``{"id", "hostname", "platform"}``, as the ``crowdstrike`` inventory gives
    them. ``"refresh": true`` reads the host again; ``"start": false`` only says
    what is already known, for a host that is offline and cannot be asked.

    Returns at once. A read takes seconds, so this starts it and answers
    ``{"state": "scanning"}``; the caller asks again until it is ``done``,
    ``failed`` or ``skipped``. A finished read is kept, and answered from until
    a refresh — a failure too, so that a caller that polls does not start a new
    read on every frame of a screen that shows the error.

    A ``done`` answer is ready to show: ``headline``, ``columns`` and ``groups``
    (a title and its rows each) in the language Limen is in, and ``at`` — when it
    was read — plus every fact as ``section``/``item``/``value``. A Windows host
    also has ``specs``: a title and the lines of Settings' Device specifications.
    """
    _sync_locale()
    _drain_log(host)
    hid = str(params.get("id") or "")
    if not hid:
        return {"state": "failed", "error": "no host id"}
    with _lock:
        known = dict(_reads.get(hid) or {})
    if known and (known["state"] == "scanning" or not params.get("refresh")):
        return _read_answer(known)
    if not params.get("start", True):
        return _read_answer(known) if known else {"state": "none"}

    # The token is fetched here, on the dispatch thread, as for a fleet scan.
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"crowdstrike-panel: auth failed: {exc}")
        return {"state": "failed", "error": str(exc)}
    hostname = params.get("hostname") or hid
    platform = params.get("platform") or ""
    with _lock:
        _reads[hid] = {"state": "scanning", "at": 0.0, "started": time.time()}

    def run():
        done = _read(hid, hostname, platform, token, base)
        done["at"] = time.time()
        with _lock:
            _reads[hid] = done

    threading.Thread(target=run, name=f"panel-system-read-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: reading the system of {hostname}")
    return {"state": "scanning"}


def _read_answer(read):
    """What `read_host` says about a read, ready to show."""
    out = {
        "state": read["state"],
        "at": read.get("at", 0.0),
        "error": read.get("error", ""),
        "notes": list(read.get("notes", [])),
    }
    if read["state"] == "scanning":
        # How long it has been going, so a screen waiting on it can say so —
        # an RTR read takes tens of seconds, and a still screen reads as stuck.
        out["elapsed"] = int(time.time() - read.get("started", time.time()))
    if read["state"] == "done":
        rows = read["facts"]
        out["headline"] = _headline(rows)
        specs = _device_specs(rows)
        if specs:
            out["specs"] = {"title": t("spec.title"), "rows": specs}
        out["columns"] = columns()
        out["groups"] = [
            {"title": section_title(section),
             "rows": [[f["item"], f["value"]] for f in facts]}
            for section, facts in _sections(rows)
        ]
        out["facts"] = [{"section": r["section"], "item": r["item"],
                         "value": r["value"]} for r in rows]
    return out


_READERS["system"] = read_host
