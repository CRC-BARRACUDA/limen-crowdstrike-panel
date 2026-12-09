"""Falcon RTR as the console and the file manager use it: the HTTP calls, and a
session per host that is kept open."""

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from app import t


_SESSION_FOR = 8 * 60         # RTR drops an idle session at ten minutes
# Per (use, host): the open RTR session — {"id": id, "at": last used}. The
# console and the file manager each have their own, so a `cd` the file manager
# makes before a `put` never moves the console's prompt.
_rtr_sessions = {}
# Per host: the working directory, as the host last reported it. The panel's
# own record rather than only the session's: a session Falcon drops starts
# again at its default, and a script runs in a process of its own — both are
# put back here, so the prompt is always where the next command will run.
_cwd = {}
_console_lock = threading.Lock()


def _http(method, url, token, body=None, form=None):
    """One Falcon API call: its status and its JSON answer. `body` goes as JSON;
    `form` — `{"fields": {name: text}, "file": (field, filename, bytes)}` — as
    multipart, which is how put-files takes an upload."""
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    elif form is not None:
        cut = "limen" + uuid.uuid4().hex
        parts = []
        for k, v in (form.get("fields") or {}).items():
            parts.append(f'--{cut}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n'
                         .encode() + str(v).encode("utf-8") + b"\r\n")
        if form.get("file"):
            field, fname, blob = form["file"]
            parts.append(f'--{cut}\r\nContent-Disposition: form-data; name="{field}"; '
                         f'filename="{fname}"\r\nContent-Type: application/octet-stream\r\n\r\n'
                         .encode() + blob + b"\r\n")
        parts.append(f"--{cut}--\r\n".encode())
        headers["Content-Type"] = f"multipart/form-data; boundary={cut}"
        data = b"".join(parts)
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        # Falcon says why in the body; the status alone would only say "no".
        try:
            body = json.loads(exc.read().decode("utf-8") or "{}")
        except ValueError:
            body = {}
        return exc.code, body


def _auth(host):
    """Bearer token + API base from the crowdstrike capability."""
    token = (host.call("crowdstrike", "token", {}) or {}).get("token")
    base = ((host.call("crowdstrike", "api", {}) or {})
            .get("base_url", "https://api.crowdstrike.com").rstrip("/"))
    if not token:
        raise RuntimeError(t("console.no_token"))
    return token, base


def _errors(res):
    """Falcon's error messages in an answer, as one line."""
    return "; ".join(str(e.get("message", e)) for e in (res.get("errors") or []))


def _session(hid, token, base, fresh=False, slot="console"):
    """This host's RTR session — the open one, or a new one: its id, whether it
    is new, and the directory a new one starts in.

    A single-host session, the kind Falcon's own console opens. It keeps a
    working directory from one command to the next; a batch session — what the
    fleet modules open, many hosts at once — does not: `cd` in one command was
    gone by the next, and the prompt said one place while `ls` listed another.
    """
    with _console_lock:
        s = _rtr_sessions.get((slot, hid))
        if s and not fresh and time.time() - s["at"] < _SESSION_FOR:
            return s["id"], False, ""
    st, res = _http("POST", f"{base}/real-time-response/entities/sessions/v1", token,
                    {"device_id": hid, "origin": "limen", "queue_offline": False})
    r = (res.get("resources") or [{}])[0] or {}
    sid = r.get("session_id")
    if not sid:
        raise RuntimeError(_errors(res) or t("console.no_session", status=st))
    with _console_lock:
        _rtr_sessions[(slot, hid)] = {"id": sid, "at": time.time()}
    return sid, True, (r.get("pwd") or "").strip()


_POLL = 0.5     # seconds between asking whether a command has finished
_WAIT = 600     # and how long a command may take


def _send(hid, base_command, command_string, token, base, session):
    """Run one command in the session and wait for it: Falcon takes it, answers
    with a request id, and says `complete` when the host has finished. Its
    answer as stdout, stderr and errors — or no answer (None) when the command
    was never taken, which is a session gone."""
    st, res = _http("POST", f"{base}/real-time-response/entities/admin-command/v1", token,
                    {"base_command": base_command, "command_string": command_string,
                     "session_id": session, "persist": False})
    req = ((res.get("resources") or [{}])[0] or {}).get("cloud_request_id")
    if not req:
        return st, res, None
    url = (f"{base}/real-time-response/entities/admin-command/v1"
           f"?cloud_request_id={urllib.parse.quote(req)}&sequence_id=0")
    deadline = time.time() + _WAIT
    while time.time() < deadline:
        st, res = _http("GET", url, token)
        r = (res.get("resources") or [{}])[0] or {}
        if r.get("complete"):
            return st, res, {"stdout": r.get("stdout") or "", "stderr": r.get("stderr") or "",
                             "errors": res.get("errors") or [], "request": req}
        if st in (401, 403):
            # Not allowed to see it: waiting will not change that.
            return st, res, {"stdout": "", "stderr": "", "errors": res.get("errors") or [],
                             "request": req}
        # Not complete, not found yet, or a passing server error: the command
        # was taken, so the session is fine — keep asking. Reading any error
        # here as a lost session opened a new one, which starts at its default
        # directory: `cd` landed in one session and the next command in another.
        time.sleep(_POLL)
    return 408, {"errors": [{"message": t("console.timeout", s=_WAIT)}]}, None


def _out(per):
    """What one command printed, and whether any of it was an error."""
    out = (per.get("stdout") or "").rstrip()
    err = (per.get("stderr") or "").rstrip()
    falcon = _errors(per)
    return "\n".join(x for x in (out, err, falcon) if x), bool(err or falcon)


def _where(hid, token, base, session):
    """Ask the session where it is, and remember it."""
    _, _, per = _send(hid, "pwd", "pwd", token, base, session)
    lines = [ln.strip() for ln in ((per or {}).get("stdout") or "").splitlines() if ln.strip()]
    if lines:
        with _console_lock:
            _cwd[hid] = lines[-1]


def _ready_session(hid, token, base, fresh=False):
    """A session standing where this host's prompt says it is."""
    session, new, starts = _session(hid, token, base, fresh)
    if new:
        with _console_lock:
            cwd = _cwd.get(hid, "")
            if not cwd and starts:
                _cwd[hid] = starts
        if cwd and cwd != starts:
            # A session reopened starts at its default; put it back where the
            # prompt is.
            _send(hid, "cd", f'cd "{cwd}"', token, base, session)
        elif not cwd and not starts:
            _where(hid, token, base, session)
    return session
