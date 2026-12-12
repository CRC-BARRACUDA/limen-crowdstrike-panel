"""The Files section: two panes, their state, and what each operation does."""

import os
import threading

from limen_sdk import Label
from app import _host, m, t
from frame import _VIEWS, _panel
from files.fs import (
    _bad_name,
    _local_delete,
    _local_list,
    _local_parent,
    _remote_parent,
    _rjoin,
    _win,
)
from rtr import _auth, _console_lock, _cwd
from files.transfer import (
    _download,
    _remote_delete,
    _remote_list,
    _upload,
    _upload_folder,
)


# The Files section's two panes, as Midnight Commander has them. On a Limen
# without the widget the section says to update Limen.
try:
    from limen_sdk import Commander
except ImportError:  # Limen without the commander
    Commander = None


# --------------------------------------------------------------------------- #
# Files: two panes, as Midnight Commander has them — this PC on the left, the
# host on the right.
# --------------------------------------------------------------------------- #
# Limen's `commander` widget keeps the cursor, the marks and which pane is
# active, and asks `files_op` for everything else as {op, pane, path, names}:
# `open` a folder, go `up`, `refresh`, `copy` to the other pane, `delete`. Copy
# and delete have been through Limen's confirmation window by then.
#
# This PC is read and written directly. The host is reached over an RTR session
# of its own (slot "files"), apart from the console's, so the `cd` a copy makes
# never moves the console's prompt:
#
#   list       a short script, one line per entry: `kind|size|modified|name`
#   delete     one line back per name, in order: `+` gone, `!why` not
#   to host    Falcon's put-file library → `cd` + `put` into the folder → renamed
#              to its own name → given to the user whose home folder it is in,
#              as its owner with full access → out of the library again.
#              A folder is packed here first, and unpacked there in place of
#              the rename.
#   from host  `get` → wait until Falcon has it → saved here as `<name>.7z`.
#              Falcon hands files out only packed that way, password `infected`.
#
# One copy or delete at a time per host: it runs on a thread, says how far it
# has got under the panes, and the panel polls while it does. From the host
# only files are copied; a folder is skipped and said so. Nothing is overwritten: a file the
# other side already has by that name is left as it is, and said so.

# Per host: {"left": pane, "right": pane, "job": what is being done or "",
#            "status": the line under the panes, "said": a notice to raise once,
#            "started": the host side has been asked for its first listing}.
# A pane: {"path", "entries", "error", "busy", "select"}.
_files = {}
_files_lock = threading.Lock()


def _pane():
    return {"path": "", "entries": [], "error": "", "busy": False, "select": ""}


# --------------------------------------------------------------------------- #
# State, listing and jobs.
# --------------------------------------------------------------------------- #
def _files_state(h, host):
    """This host's two panes, made the first time — this PC at its user's home,
    the host where its console last was (or at the top) — listed as they are."""
    hid = h.get("id", "")
    with _files_lock:
        st = _files.get(hid)
        if st is None:
            st = _files[hid] = {"left": _pane(), "right": _pane(), "job": "", "status": "",
                                "said": None, "started": False}
            home = os.path.expanduser("~")
            try:
                st["left"].update(path=home, entries=_local_list(home))
            except OSError as exc:
                st["left"].update(path=home, error=exc.strerror or str(exc))
        start = not st["started"] and bool(h.get("reachable"))
        if start:
            st["started"] = True
        elif not st["started"]:
            st["right"]["error"] = t("panel.needs_online")
    if start:
        with _console_lock:
            cwd = _cwd.get(hid, "")
        try:
            token, base = _auth(host)
        except Exception as exc:  # noqa: BLE001
            with _files_lock:
                st["started"] = False
                st["right"]["error"] = str(exc)
            return st
        _list_remote(hid, h, cwd or ("C:\\" if _win(h) else "/"), "", token, base, "first")
    return st


def _list_remote(hid, h, path, select, token, base, mode):
    """List the host's `path` on a thread, the pane busy until it is done.

    `mode` says what a failure does: "go" (moving to another folder) stays where
    it was and says why; "refresh" says why in the pane; "first" says why in the
    pane, after trying the top of the host too."""
    win = _win(h)

    def work():
        try:
            try:
                where, entries = _remote_list(hid, path, win, token, base)
            except Exception:  # noqa: BLE001
                top = "C:\\" if win else "/"
                if mode != "first" or path == top:
                    raise
                where, entries = _remote_list(hid, top, win, token, base)
            with _files_lock:
                _files[hid]["right"].update(path=where, entries=entries, error="", select=select)
        except Exception as exc:  # noqa: BLE001
            with _files_lock:
                st = _files[hid]
                if mode == "go":
                    st["said"] = {"level": "warning",
                                  "text": t("files.cant_open", path=path or "…", err=str(exc))}
                else:
                    st["right"]["error"] = str(exc)
                    if mode == "first":
                        st["right"]["path"] = path
        finally:
            with _files_lock:
                _files[hid]["right"]["busy"] = False

    with _files_lock:
        _files[hid]["right"]["busy"] = True
    threading.Thread(target=work, name=f"panel-files-{hid}", daemon=True).start()


def _relist_local(hid):
    """List this PC's pane again where it is now."""
    with _files_lock:
        path = _files[hid]["left"]["path"]
    try:
        entries, error = _local_list(path), ""
    except OSError as exc:
        entries, error = None, exc.strerror or str(exc)
    with _files_lock:
        pane = _files[hid]["left"]
        if pane["path"] == path:
            pane["error"] = error
            if entries is not None:
                pane["entries"] = entries


def _relist_remote(hid, h, token, base):
    """List the host's pane again, on the thread already running."""
    with _files_lock:
        path = _files[hid]["right"]["path"]
    try:
        where, entries = _remote_list(hid, path, _win(h), token, base)
        with _files_lock:
            _files[hid]["right"].update(path=where, entries=entries, error="")
    except Exception as exc:  # noqa: BLE001
        with _files_lock:
            _files[hid]["right"]["error"] = str(exc)


def _job(hid, label, work):
    """Run a copy or delete on a thread: `label` under the panes while it runs,
    then what it came to — under the panes, and as a notice."""
    with _files_lock:
        st = _files[hid]
        st["job"] = st["status"] = label

    def progress(text):
        with _files_lock:
            _files[hid]["status"] = text

    def run():
        try:
            level, text = work(progress)
        except Exception as exc:  # noqa: BLE001
            level, text = "error", str(exc)
        with _files_lock:
            st = _files[hid]
            st["job"] = ""
            st["status"] = text
            st["said"] = {"level": level, "text": text}

    threading.Thread(target=run, name=f"panel-files-job-{hid}", daemon=True).start()


def _summary(done_key, done, skipped, failed, extra=()):
    """What a job came to, in one line, and how it went."""
    parts = ([t(done_key, n=len(done))] if done else []) + list(extra) + list(skipped)
    parts += [t("files.failed", what=f) for f in failed]
    level = ("error" if failed and not done else
             "warning" if failed or skipped else "ok")
    return level, " · ".join(parts) or t("files.nothing")


def _to_host_work(hid, h, src_dir, dest, names, token, base):
    """Copy names from this PC's `src_dir` to the host's `dest`."""
    win = _win(h)

    def work(progress):
        with _files_lock:
            there = {(e["name"].lower() if win else e["name"])
                     for e in _files[hid]["right"]["entries"]}
        done, skipped, failed, extra = [], [], [], []
        for i, name in enumerate(names, 1):
            src = os.path.join(src_dir, name)
            folder = os.path.isdir(src)
            if (name.lower() if win else name) in there:
                skipped.append(t("files.skip_exists", name=name))
                continue
            # A folder goes as one packed file, and is unpacked on the host.
            progress(t("files.packing" if folder else "files.copying",
                       i=i, n=len(names), name=name))
            try:
                r = (_upload_folder if folder else _upload)(hid, h, src, dest, name, token, base)
            except Exception as exc:  # noqa: BLE001
                failed.append(f"{name}: {exc}")
                continue
            if r["left"]:
                extra.append(t("files.left_in_library", lib=r["left"]))
            if r["state"] == "exists":
                skipped.append(t("files.skip_exists", name=name))
                continue
            done.append(name)
            if r["owner"]:
                extra.append(t("files.owned", name=name, owner=r["owner"]))
            elif r["owner_err"]:
                extra.append(t("files.owner_failed", name=name, err=r["owner_err"]))
        progress(t("files.relisting"))
        _relist_remote(hid, h, token, base)
        return _summary("files.copied", done, skipped, failed, extra)

    return work


def _from_host_work(hid, h, folder, dest_dir, names, token, base):
    """Copy names from the host's `folder` to this PC's `dest_dir`, packed."""

    def work(progress):
        with _files_lock:
            kinds = {e["name"]: e["dir"] for e in _files[hid]["right"]["entries"]}
        saved, skipped, failed = [], [], []
        for i, name in enumerate(names, 1):
            if kinds.get(name):
                skipped.append(t("files.skip_dir", name=name))
                continue
            progress(t("files.fetching", i=i, n=len(names), name=name))
            try:
                saved.append(_download(hid, h, folder, name, dest_dir, token, base))
            except Exception as exc:  # noqa: BLE001
                failed.append(f"{name}: {exc}")
        _relist_local(hid)
        extra = [t("files.saved_as", names=", ".join(saved))] if saved else []
        return _summary("files.copied", saved, skipped, failed, extra)

    return work


# --------------------------------------------------------------------------- #
# The screen and what it asks.
# --------------------------------------------------------------------------- #
def _files_view(h, host):
    """The Files section: the two panes, down to the bottom of the window."""
    if Commander is None:
        return [Label(t("files.needs_limen"), style="weak")], False, None
    hid = h.get("id", "")
    win = _win(h)
    _files_state(h, host)
    with _files_lock:
        st = _files[hid]
        left, right = dict(st["left"]), dict(st["right"])
        status, said = st["status"], st["said"]
        st["said"] = None
        polling = left["busy"] or right["busy"] or bool(st["job"])
    left.update(title=t("files.local"), up=_local_parent(left["path"])[0] is not None)
    title = h.get("hostname", "")
    if win and not right["path"] and right["entries"]:
        title += " · " + t("files.drives")
    right.update(title=title,
                 up=bool(right["path"]) and _remote_parent(right["path"], win)[0] is not None)
    return [
        Commander("panel.files", left, right, calls="files_op",
                  args={"id": hid}, status=status, fill=True),
    ], polling, said


def _warn(text):
    return {"level": "warning", "text": text}


def _files_local(h, host, op, names, path):
    """An op on this PC's pane. A notice to raise, or None."""
    hid = h["id"]
    win_here = os.name == "nt"
    with _files_lock:
        st = _files[hid]
        here, job = st["left"]["path"], st["job"]
    if op in ("open", "up", "refresh"):
        if op == "open":
            if not names or _bad_name(names[0], win_here):
                return None
            to, select = os.path.join(here, names[0]), ""
        elif op == "up":
            to, select = _local_parent(here)
            if to is None:
                return None
        else:
            to, select = here, ""
        try:
            entries = _local_list(to)
        except OSError as exc:
            if op == "refresh":
                with _files_lock:
                    st["left"]["error"] = exc.strerror or str(exc)
                return None
            return _warn(t("files.cant_open", path=to, err=exc.strerror or str(exc)))
        with _files_lock:
            st["left"].update(path=os.path.normpath(to), entries=entries, error="",
                              select=select)
        return None
    if op not in ("copy", "delete") or not names:
        return None
    if job:
        return _warn(t("files.wait", job=job))
    if path is not None and path != here:
        return _warn(t("files.moved"))
    if any(_bad_name(n, win_here) for n in names):
        return _warn(t("files.bad_name"))
    if op == "delete":
        def work(progress):
            gone, failed = _local_delete(here, names)
            _relist_local(hid)
            return _summary("files.deleted", gone, [], failed)
        _job(hid, t("files.deleting", n=len(names), where=here), work)
        return None
    # Copy to the host.
    if not h.get("reachable"):
        return _warn(t("panel.needs_online"))
    with _files_lock:
        dest, busy = st["right"]["path"], st["right"]["busy"]
    if busy or (_win(h) and not dest):
        return _warn(t("files.not_here"))
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        return _warn(str(exc))
    host.log(f"crowdstrike-panel: copy to {h.get('hostname')}:{dest}: {', '.join(names)}")
    _job(hid, t("files.copying_n", n=len(names), to=dest),
         _to_host_work(hid, h, here, dest, names, token, base))
    return None


def _files_remote(h, host, op, names, path):
    """An op on the host's pane. A notice to raise, or None."""
    hid = h["id"]
    win = _win(h)
    with _files_lock:
        st = _files[hid]
        here, job, busy = st["right"]["path"], st["job"], st["right"]["busy"]
    if busy or op not in ("open", "up", "refresh", "copy", "delete"):
        return None
    if not h.get("reachable"):
        return _warn(t("panel.needs_online"))
    if job:
        return _warn(t("files.wait", job=job))
    if op in ("copy", "delete"):
        if not names:
            return None
        if path is not None and path != here:
            return _warn(t("files.moved"))
        if win and not here:
            return _warn(t("files.not_here"))
        if any(_bad_name(n, win) for n in names):
            return _warn(t("files.bad_name"))
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        return _warn(str(exc))
    if op == "open":
        if not names or not names[0] or names[0] in (".", "..") or "\0" in names[0]:
            return None
        _list_remote(hid, h, _rjoin(here, names[0], win), "", token, base, "go")
    elif op == "up":
        to, select = _remote_parent(here, win)
        if to is not None:
            _list_remote(hid, h, to, select, token, base, "go")
    elif op == "refresh":
        _list_remote(hid, h, here, "", token, base, "refresh")
    elif op == "delete":
        host.log(f"crowdstrike-panel: delete on {h.get('hostname')}:{here}: {', '.join(names)}")

        def work(progress):
            gone, failed = _remote_delete(hid, h, here, names, token, base, progress)
            progress(t("files.relisting"))
            _relist_remote(hid, h, token, base)
            return _summary("files.deleted", gone, [], failed)
        _job(hid, t("files.deleting", n=len(names), where=here), work)
    else:
        with _files_lock:
            dest = st["left"]["path"]
        host.log(f"crowdstrike-panel: copy from {h.get('hostname')}:{here}: {', '.join(names)}")
        _job(hid, t("files.copying_n", n=len(names), to=dest),
             _from_host_work(hid, h, here, dest, names, token, base))
    return None


@m.method("files_op")
def files_op(params, host):
    """What the commander asks: `op` on `pane` ("left" / "right") at `path`,
    about `names` — copy and delete after Limen's confirmation window."""
    hid = params.get("id") or ""
    h = _host(hid)
    if h is None:
        return _panel(hid, "files", host)
    _files_state(h, host)
    op = str(params.get("op") or "")
    names = [str(n) for n in (params.get("names") or [])]
    path = params.get("path")
    path = str(path) if path is not None else None
    handle = _files_remote if params.get("pane") == "right" else _files_local
    return _panel(hid, "files", host, notice=handle(h, host, op, names, path))


_VIEWS["files"] = _files_view
