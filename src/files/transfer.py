"""The file manager's side of RTR: listing, copying to and from the host, deleting."""

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from app import m, t
from files.fs import (
    _SCRIPT_MAX,
    _chunks,
    _delete_script,
    _free_name,
    _home_of,
    _human,
    _list_script,
    _pack,
    _parse_listing,
    _place_script,
    _rjoin,
    _unpack_script,
    _win,
)
from rtr import (
    _console_lock,
    _cwd,
    _errors,
    _http,
    _out,
    _rtr_sessions,
    _send,
    _session,
)


_FILES_POLL = 1.5              # seconds between asks while Falcon fetches a file
_FILES_WAIT = 30 * 60          # how long a file may take to reach Falcon
_PUT_MAX = 300 * 1024 * 1024   # the most the panel sends: it is held in memory
_UNPACK_WAIT = 600             # seconds a folder may take to unpack on the host
_7Z = b"7z\xbc\xaf\x27\x1c"    # how a 7z archive starts


# --------------------------------------------------------------------------- #
# The host: talking to it.
# --------------------------------------------------------------------------- #
def _http_raw(method, url, token, data=None, ctype=None):
    """An HTTP call whose body is not JSON one way or the other: a file going
    up, a packed file coming down. Its status, body and content type."""
    headers = {"Authorization": f"Bearer {token}"}
    if ctype:
        headers["Content-Type"] = ctype
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), (exc.headers.get("Content-Type", "") if exc.headers else "")


def _json(raw):
    try:
        v = json.loads((raw or b"").decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return {}
    return v if isinstance(v, dict) else {}


def _multipart(fields, filename, data):
    """A multipart/form-data body: the fields, then the file. With its type."""
    boundary = "limen" + uuid.uuid4().hex
    out = bytearray()
    for k, v in fields.items():
        out += f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n'.encode()
        out += str(v).encode("utf-8") + b"\r\n"
    out += (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    out += data + f"\r\n--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def _fm_send(hid, base_command, text, token, base):
    """One command in this host's file session: its answer and the session it
    ran in. A session Falcon has dropped is opened again, once."""
    sid = _session(hid, token, base, slot="files")[0]
    st, res, per = _send(hid, base_command, text, token, base, sid)
    if per is None:
        sid = _session(hid, token, base, fresh=True, slot="files")[0]
        st, res, per = _send(hid, base_command, text, token, base, sid)
    if per is None:
        raise RuntimeError(_errors(res) or t("console.no_answer", status=st))
    with _console_lock:
        s = _rtr_sessions.get(("files", hid))
        if s:
            s["at"] = time.time()
    return per, sid


def _fm_check(per):
    """A built-in command's answer, raising what went wrong if it did."""
    out, troubled = _out(per)
    if troubled:
        raise RuntimeError(out or t("files.refused"))
    return out


def _fm_script(hid, script, token, base, timeout=120):
    """A script on the host: what it printed. Raises with what went wrong when
    Falcon or the host refused it."""
    if "`" in script:
        # It travels in a ``` block, which a backtick would end.
        raise RuntimeError(t("console.backtick"))
    if len(script.encode("utf-8")) > _SCRIPT_MAX:
        raise RuntimeError(t("files.too_long"))
    per, _ = _fm_send(hid, "runscript",
                      f"runscript -Timeout={timeout} -Raw=```{script}```", token, base)
    out = per.get("stdout") or ""
    if not out.strip():
        why = (per.get("stderr") or "").strip() or _errors(per)
        if why:
            raise RuntimeError(why)
    return out


def _remote_list(hid, path, win, token, base):
    """The host's folder: where it is, as the host names it, and its entries."""
    where, entries, why = _parse_listing(
        _fm_script(hid, _list_script(path, win), token, base, timeout=60))
    if why or where is None:
        raise RuntimeError(why or t("files.no_listing"))
    return where, entries


def _console_back(hid, sid, token, base):
    """If Falcon gave the file manager the console's own session, put it back
    where the console's prompt says it is — a `cd` here is not the console's."""
    with _console_lock:
        c = _rtr_sessions.get(("console", hid))
        cwd = _cwd.get(hid, "")
    if c and c.get("id") == sid and cwd:
        _send(hid, "cd", f'cd "{cwd}"', token, base, sid)


def _drop_put_file(lib, put_id, token, base):
    """Take the file out of Falcon's put-file library again — it was only the way
    across. Whether it is gone."""
    try:
        ids = [put_id] if put_id else []
        if not ids:
            q = urllib.parse.quote(f"name:'{lib}'")
            _, res = _http("GET", f"{base}/real-time-response/queries/put-files/v1?filter={q}", token)
            ids = [i for i in (res.get("resources") or []) if isinstance(i, str)]
        gone = bool(ids)
        for i in ids:
            st, _ = _http("DELETE", f"{base}/real-time-response/entities/put-files/v1"
                                    f"?ids={urllib.parse.quote(i)}", token)
            gone = gone and st < 300
        return gone
    except Exception:  # noqa: BLE001
        return False


def _upload_folder(hid, h, src, dest, name, token, base):
    """One folder from this PC into `dest` on the host: packed here, sent as
    one file, unpacked there, and the archive deleted at both ends. What
    `_upload` answers."""
    try:
        packed = _pack(src, name, _win(h), _PUT_MAX)
    except ValueError as exc:
        raise RuntimeError(t("files.too_big_packed", size=_human(exc.args[0]),
                             max=_human(_PUT_MAX))) from None
    try:
        return _upload(hid, h, packed, dest, name, token, base, unpack=True)
    finally:
        os.remove(packed)


def _upload(hid, h, src, dest, name, token, base, unpack=False):
    """One file from this PC into `dest` on the host, under its own name:
    {"state": "placed" | "exists", "owner", "owner_err", "left": the library
    name when it could not be taken out of the library again}.

    With `unpack`, `src` is an archive holding the folder `name`: it is
    unpacked in `dest` and deleted there, rather than renamed.
    """
    win = _win(h)
    size = os.path.getsize(src)
    if size > _PUT_MAX:
        raise RuntimeError(t("files.too_big", size=_human(size), max=_human(_PUT_MAX)))
    if '"' in dest:
        raise RuntimeError(t("files.bad_path"))
    with open(src, "rb") as f:
        data = f.read()
    # Its own name in the library, so it cannot meet another file's there, and
    # a plain one, so `put` needs no quoting.
    lib = "limen-" + uuid.uuid4().hex[:16]
    if unpack:
        # What unpacks a zip on Windows goes by the name's ending.
        lib += ".zip" if win else ".tgz"
    body, ctype = _multipart({
        "name": lib,
        "description": f"Limen: {name} for {h.get('hostname', '')}",
        "comments_for_audit_log": f"Limen file manager: {name} to {dest}",
    }, lib, data)
    st, raw, _ = _http_raw("POST", f"{base}/real-time-response/entities/put-files/v1",
                           token, body, ctype)
    res = _json(raw)
    if st >= 300:
        raise RuntimeError(_errors(res) or t("files.upload_failed", status=st))
    first = (res.get("resources") or [None])[0]
    put_id = first.get("id") if isinstance(first, dict) else None
    try:
        for _ in range(2):
            per, sid = _fm_send(hid, "cd", f'cd "{dest}"', token, base)
            _fm_check(per)
            per, sid2 = _fm_send(hid, "put", f"put {lib}", token, base)
            if sid2 == sid:
                break
            # The session was opened again between the two, and a new one
            # starts at its default folder: once more, in the new one.
        _fm_check(per)
        _console_back(hid, sid2, token, base)
        if unpack:
            out = _fm_script(hid, _unpack_script(dest, lib, name, _home_of(dest, win), win),
                             token, base, timeout=_UNPACK_WAIT)
        else:
            out = _fm_script(hid, _place_script(dest, lib, name, _home_of(dest, win), win),
                             token, base)
    finally:
        left = "" if _drop_put_file(lib, put_id, token, base) else lib
    marks = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if "?" in marks:
        return {"state": "exists", "owner": "", "owner_err": "", "left": left}
    if "+" not in marks:
        why = next((m[1:] for m in marks if m.startswith("!")), "")
        raise RuntimeError(why or t("files.not_placed"))
    return {"state": "placed",
            "owner": next((m[1:] for m in marks if m.startswith("=")), ""),
            "owner_err": next((m[1:] for m in marks if m.startswith("~")), ""),
            "left": left}


def _download(hid, h, folder, name, dest_dir, token, base):
    """One file from the host's `folder` into `dest_dir` here, as `<name>.7z`:
    the name it was saved under."""
    full = _rjoin(folder, name, _win(h))
    if '"' in full:
        raise RuntimeError(t("files.bad_path"))
    per, sid = _fm_send(hid, "get", f'get "{full}"', token, base)
    _fm_check(per)
    req = per.get("request") or ""
    q = urllib.parse.quote
    # The host sends the file to Falcon after `get` has answered: wait for it.
    deadline = time.time() + _FILES_WAIT
    found = None
    while found is None and time.time() < deadline:
        _, res = _http("GET", f"{base}/real-time-response/entities/file/v2?session_id={q(sid)}",
                       token)
        for r in res.get("resources") or []:
            if (isinstance(r, dict) and r.get("sha256")
                    and (r.get("cloud_request_id") == req or (not req and r.get("name") == full))):
                found = r
        if found is None:
            time.sleep(_FILES_POLL)
    if found is None:
        raise RuntimeError(t("files.not_fetched", s=_FILES_WAIT))
    url = (f"{base}/real-time-response/entities/extracted-file-contents/v1"
           f"?session_id={q(sid)}&sha256={q(found['sha256'])}&filename={q(name)}")
    data = None
    while data is None and time.time() < deadline:
        st, raw, _ = _http_raw("GET", url, token)
        if st == 200 and raw[:6] == _7Z:
            data = raw
        elif st in (401, 403):
            raise RuntimeError(_errors(_json(raw)) or t("files.denied", status=st))
        else:
            time.sleep(_FILES_POLL)
    if data is None:
        raise RuntimeError(t("files.not_fetched", s=_FILES_WAIT))
    target = _free_name(os.path.join(dest_dir, name + ".7z"))
    with open(target, "xb") as f:
        f.write(data)
    # Falcon keeps the file for the session; it is here now.
    try:
        fid = found.get("id") or found.get("sha256")
        _http("DELETE", f"{base}/real-time-response/entities/file/v2"
                        f"?session_id={q(sid)}&ids={q(str(fid))}", token)
    except Exception:  # noqa: BLE001
        pass
    return os.path.basename(target)


def _remote_delete(hid, h, folder, names, token, base, progress):
    """Delete names in the host's `folder`: what went, and what did not and why."""
    win = _win(h)
    gone, failed = [], []
    done = 0
    for run in _chunks(names, lambda c: _delete_script(folder, c, win)):
        progress(t("files.deleting_at", i=done + 1, n=len(names), name=run[0]))
        out = _fm_script(hid, _delete_script(folder, run, win), token, base, timeout=600)
        marks = [ln.strip() for ln in out.splitlines()
                 if ln.strip() and ln.strip()[0] in "+!"]
        for i, name in enumerate(run):
            m = marks[i] if i < len(marks) else "!" + t("files.no_answer_for")
            if m == "+":
                gone.append(name)
            else:
                failed.append(f"{name}: {m[1:]}")
        done += len(run)
    return gone, failed
