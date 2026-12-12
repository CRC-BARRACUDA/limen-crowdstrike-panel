"""The Console section: lines typed in it run on the host, over RTR."""

import threading
import time

from limen_sdk import Button, Label, Row, Separator, Text
from app import _host, m, t
from frame import _VIEWS, _panel
from rtr import (
    _auth,
    _console_lock,
    _cwd,
    _errors,
    _out,
    _ready_session,
    _rtr_sessions,
    _send,
    _where,
)
from widgets import _Locked, _with_notice


# The console as one box, a transcript and a prompt, as an SSH session. On a
# Limen without it, the console is a field and a Run button instead.
try:
    from limen_sdk import Terminal
except ImportError:  # Limen without the terminal
    Terminal = None


# --------------------------------------------------------------------------- #
# Console: commands typed here run on the host, over RTR.
# --------------------------------------------------------------------------- #
# A line is one of two things. Falcon's own RTR commands — `ls`, `ps`, `cd`,
# `reg query`, `get`, `kill` … — are sent as they are, as in Falcon's console.
# Anything else is a script: PowerShell on Windows, the shell elsewhere, run
# through `runscript -Raw` like every other module here. So `Get-NetAdapter`
# works as typed.
#
# One RTR session per host, kept open while it is used, so that `cd` carries
# over from one command to the next — the session is the working directory.
# Each command runs on a thread of its own and the screen polls it, so a long
# one leaves Limen free.

_RTR_COMMANDS = {
    "cat", "cd", "clear", "cp", "encrypt", "env", "eventlog", "filehash", "get",
    "getsid", "help", "history", "ipconfig", "kill", "ls", "map", "memdump",
    "mkdir", "mount", "mv", "netstat", "ps", "put", "put-and-run", "pwd", "reg",
    "restart", "rm", "run", "runscript", "shutdown", "unmap", "update",
    "xmemdump", "zip",
}
_CONSOLE_KEEP = 50            # commands kept per host
_OUTPUT_MAX = 64 * 1024       # characters of output kept per command

# Per host: what has been run, newest last — {"line", "state", "out", "at", "took"}.
_console = {}
# How many commands have been run, per host: names each one's input field, so
# the box is empty again after Run. A field keeps what was typed in it for as
# long as it is on screen; a new field is a new, empty one.
_console_runs = {}
# Per host: opening the session when the console is first shown, so the prompt
# says where it is before anything is typed — {"state": "connecting" | "done" |
# "failed", "err": why}.
_connect = {}


def _script(line, platform, cwd):
    """A typed line as a script, started where the prompt is: a script runs in
    a process of its own, which would otherwise start in its own default.

    On Windows its output is formatted the way a PowerShell window formats it.
    A window passes what a command returns through the formatter before
    printing it; a script run over RTR does not, and an object comes back as
    its bare text — `@{EnableDHCP=1; IPAddress=System.Collections.ArrayList}`
    — with lists named instead of shown. `Out-String` is that formatter.
    """
    if (platform or "").lower().startswith("win"):
        go = "Set-Location -LiteralPath '" + cwd.replace("'", "''") + "'\n" if cwd else ""
        return go + "& {\n" + line + "\n} | Out-String -Width 400"
    if not cwd:
        return line
    return "cd '" + cwd.replace("'", "'\\''") + "' || exit 1\n" + line


def _run_line(hid, line, platform, token, base):
    """Run one console line on the host: its output, whether it erred, and the
    directory it ran in."""
    first = line.split()[0].lower()
    if first not in _RTR_COMMANDS and "`" in line:
        # A script is sent inside a ``` block, which a backtick would end early
        # — and PowerShell's own escape character is the backtick, so this says
        # so rather than sending something that would run cut short.
        raise RuntimeError(t("console.backtick"))

    def command():
        if first in _RTR_COMMANDS:
            return first, line
        with _console_lock:
            cwd = _cwd.get(hid, "")
        return "runscript", f"runscript -Timeout=300 -Raw=```{_script(line, platform, cwd)}```"

    session = _ready_session(hid, token, base)
    with _console_lock:
        # Known now even on a first command: opening the session asked.
        ran_in = _cwd.get(hid, "")
    base_command, text = command()
    st, res, per = _send(hid, base_command, text, token, base, session)
    reopened = False
    if per is None:
        # The command was not taken: the session is gone on Falcon's side. One
        # new one — put back where the prompt is — and once more. Said in the
        # output, so a session that keeps being reopened is seen, not guessed at.
        session = _ready_session(hid, token, base, fresh=True)
        reopened = True
        base_command, text = command()
        st, res, per = _send(hid, base_command, text, token, base, session)
    if per is None:
        raise RuntimeError(_errors(res) or t("console.no_answer", status=st))
    with _console_lock:
        _rtr_sessions[("console", hid)]["at"] = time.time()
    out, troubled = _out(per)
    if first == "cd" and not troubled:
        # Where it landed, as the host says — `cd ..` and relative paths are
        # the host's to resolve, not the prompt's to guess. `cd` answers with
        # the directory it moved to; only if it says nothing like one is the
        # session asked.
        landed = [ln.strip() for ln in (per.get("stdout") or "").splitlines() if ln.strip()]
        if landed and (":\\" in landed[-1] or landed[-1].startswith(("/", "\\\\"))):
            with _console_lock:
                _cwd[hid] = landed[-1]
        else:
            _where(hid, token, base, session)
    if reopened:
        out = (out + "\n" if out else "") + t("console.reopened")
    if len(out) > _OUTPUT_MAX:
        out = out[:_OUTPUT_MAX] + "\n" + t("console.cut", n=_OUTPUT_MAX)
    return out, troubled, ran_in


@m.method("console_run")
def console_run(params, host):
    """The console's Run: the typed line goes to the host."""
    hid = params.get("id") or ""
    h = _host(hid)
    if h is None:
        return _panel(hid, "console", host)
    line = str(params.get("rtr.cmd") or params.get(_console_field(hid)) or "").strip()
    if not line:
        return _panel(hid, "console", host)
    with _console_lock:
        # A command opens the session itself; a failed connect is tried again.
        if (_connect.get(hid) or {}).get("state") == "failed":
            _connect.pop(hid, None)
    if line.lower() in ("clear", "cls"):
        # As in a shell: the screen, not the host. Nothing is sent.
        with _console_lock:
            _console.pop(hid, None)
        return _panel(hid, "console", host)
    with _console_lock:
        if any(e["state"] == "running" for e in _console.get(hid, [])):
            busy = True
        else:
            busy = False
            entry = {"line": line, "state": "running", "out": "", "at": time.time(), "took": 0,
                     "cwd": _cwd.get(hid, "")}
            _console.setdefault(hid, []).append(entry)
            del _console[hid][:-_CONSOLE_KEEP]
            _console_runs[hid] = _console_runs.get(hid, 0) + 1
    if busy:
        return _with_notice(_panel(hid, "console", host), "warning", t("console.busy"))
    # The token on the dispatch thread: the host bridge is not for workers.
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        entry.update(state="failed", out=str(exc))
        return _panel(hid, "console", host)
    platform = h.get("platform", "")

    def work():
        try:
            out, troubled, ran_in = _run_line(hid, line, platform, token, base)
            state = "error" if troubled else "done"
        except Exception as exc:  # noqa: BLE001
            out, state, ran_in = str(exc), "failed", entry["cwd"]
        with _console_lock:
            entry.update(state=state, out=out, cwd=ran_in, took=int(time.time() - entry["at"]))

    threading.Thread(target=work, name=f"panel-console-{hid}", daemon=True).start()
    host.log(f"crowdstrike-panel: console on {h.get('hostname')}: {line}")
    return _panel(hid, "console", host)


@m.method("console_clear")
def console_clear(params, host):
    """Forget what this host's console has shown. Nothing on the host changes."""
    with _console_lock:
        _console.pop(params.get("id"), None)
    return _panel(params.get("id"), "console", host)


def _prompt(cwd, windows):
    """The prompt, as the host's own shell writes it: `C:\\Users>` on Windows,
    `/home/user $` elsewhere. Empty until the host has said where it is."""
    if not cwd:
        return ""
    return f"{cwd}>" if windows else f"{cwd} $"


def _connect_start(hid, host):
    """Open the host's session when its console is first shown — as ssh does on
    connecting — so the first prompt is the host's own, not a bare `>`."""
    with _console_lock:
        if _cwd.get(hid) or hid in _connect:
            return
        _connect[hid] = {"state": "connecting", "err": ""}
    # The token on the dispatch thread: the host bridge is not for workers.
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        with _console_lock:
            _connect[hid] = {"state": "failed", "err": str(exc)}
        return

    def work():
        try:
            _ready_session(hid, token, base)
            done = {"state": "done", "err": ""}
        except Exception as exc:  # noqa: BLE001
            done = {"state": "failed", "err": str(exc)}
        with _console_lock:
            _connect[hid] = done

    threading.Thread(target=work, name=f"panel-connect-{hid}", daemon=True).start()


def _console_field(hid):
    return f"rtr.cmd.{_console_runs.get(hid, 0)}"


def _console_view(h, host):
    """The Console section: the line to run, and what has been run, newest first."""
    hid = h.get("id", "")
    if not h.get("reachable"):
        return [Label(t("panel.needs_online"), style="weak")], False, None
    _connect_start(hid, host)
    with _console_lock:
        entries = [dict(e) for e in _console.get(hid, [])]
        cwd = _cwd.get(hid, "")
        joining = dict(_connect.get(hid) or {})
    connecting = joining.get("state") == "connecting"
    running = any(e["state"] == "running" for e in entries)
    windows = (h.get("platform") or "").lower().startswith("win")
    now = time.time()
    if Terminal is not None:
        # One box: every command at the prompt it was typed at, and what it
        # printed under it, oldest first — the newest is where the eye already is.
        lines = []
        if connecting:
            lines.append(t("console.connecting", host=h.get("hostname", "")))
        elif joining.get("state") == "failed":
            lines.append(t("console.not_connected", err=joining.get("err", "")))
        for e in entries:
            lines.append(f"{_prompt(e.get('cwd', ''), windows) or '>'} {e['line']}")
            if e["state"] == "running":
                lines.append(t("console.running", s=int(now - e["at"])))
            elif e["out"]:
                lines.append(e["out"])
        # Down to the bottom of the window, as a terminal window is. Added to the
        # spec here rather than passed in, so a Limen whose SDK predates `fill`
        # still draws the console — at its line count.
        return [
            _Locked(Terminal("rtr.cmd", lines="\n".join(lines),
                             prompt=_prompt(cwd, windows) or ">", calls="console_run",
                             args={"id": hid}, rows=22, busy=running or connecting),
                    "", fill=True),
        ], running or connecting, None
    widgets = [
        Label(t("console.warn", host=h.get("hostname", "")), style="weak"),
        Text(_console_field(hid), label=_prompt(cwd, windows) or t("console.prompt"),
             placeholder=t("console.hint")),
        Row([Button(t("console.run"), calls="console_run", args={"id": hid},
                    primary=True, enabled=not running)]
            + ([Button(t("console.clear"), calls="console_clear", args={"id": hid})]
               if entries else [])),
    ]
    for e in reversed(entries):
        widgets.append(Separator())
        widgets.append(Label((_prompt(e.get("cwd", ""), windows) or ">") + " " + e["line"],
                             style="strong"))
        if e["state"] == "running":
            widgets.append(Label(t("console.running", s=int(now - e["at"])), style="weak"))
            continue
        tail = t("console.took", s=e["took"]) + (
            "" if e["state"] == "done" else " · " + t("console.state_" + e["state"]))
        widgets.append(Label(e["out"] or t("console.empty"), style="mono"))
        widgets.append(Label(tail, style="weak"))
    return widgets, running, None


_VIEWS["console"] = _console_view
