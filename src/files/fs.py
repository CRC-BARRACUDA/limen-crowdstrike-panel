"""Folders on both sides of the file manager: this PC read directly, the host through scripts."""

import ntpath
import os
import posixpath
import re
import shutil
import tarfile
import tempfile
import time
import zipfile


_SCRIPT_MAX = 3800             # bytes per runscript, under RTR's 4000
_HOME_SKIP = {"public", "default", "default user", "all users"}


def _win(h):
    return (h.get("platform") or "").lower().startswith("win")


def _human(n):
    """A size as a file manager writes it."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _sorted(entries):
    """Folders first, then files, each by name — as MC lists them."""
    return sorted(entries, key=lambda e: (not e["dir"], e["name"].lower()))


def _bad_name(name, win):
    """A name that is not one entry of the folder: empty, `.`, `..`, or with a
    separator in it. A copy or a delete must name exactly what it touches."""
    return (not name or name in (".", "..") or "/" in name or "\0" in name
            or (win and "\\" in name))


# --------------------------------------------------------------------------- #
# This PC.
# --------------------------------------------------------------------------- #
def _local_list(path):
    """This PC's folder, as entries. Raises OSError when it cannot be read."""
    entries = []
    with os.scandir(path) as it:
        for de in it:
            try:
                is_dir = de.is_dir()
                info = de.stat()
            except OSError:  # a link to nowhere: listed, as a file
                is_dir = False
                try:
                    info = de.stat(follow_symlinks=False)
                except OSError:
                    info = None
            entries.append({
                "name": de.name,
                "dir": is_dir,
                "size": "" if is_dir or info is None else _human(info.st_size),
                "modified": (time.strftime("%Y-%m-%d %H:%M", time.localtime(info.st_mtime))
                             if info else ""),
            })
    return _sorted(entries)


def _local_parent(path):
    """The folder above, and the name of the one come up out of; None at the top."""
    path = os.path.normpath(path)
    parent = os.path.dirname(path)
    if parent == path:
        return None, ""
    return parent, os.path.basename(path)


def _local_delete(folder, names):
    """Delete names in `folder` here: what went, and what did not and why. A
    link is removed, never followed."""
    gone, failed = [], []
    for name in names:
        p = os.path.join(folder, name)
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
            gone.append(name)
        except OSError as exc:
            failed.append(f"{name}: {exc.strerror or exc}")
    return gone, failed


def _free_name(path):
    """`path`, or `name (1).7z`, `name (2).7z` … — the first not taken. A file
    already here is never written over."""
    if not os.path.lexists(path):
        return path
    stem, ext = path[:-3], path[-3:]
    i = 1
    while os.path.lexists(f"{stem} ({i}){ext}"):
        i += 1
    return f"{stem} ({i}){ext}"


# --------------------------------------------------------------------------- #
# The host: paths, quoting, scripts.
# --------------------------------------------------------------------------- #
def _rjoin(path, name, win):
    return ntpath.join(path, name) if win else posixpath.join(path or "/", name)


def _remote_parent(path, win):
    """The folder above on the host, and the name of the one come up out of;
    None at the top. Above a Windows drive is the list of drives (path "")."""
    if win:
        if not path:
            return None, ""
        p = path.rstrip("\\/")
        if re.fullmatch(r"[A-Za-z]:", p):
            return "", p + "\\"
        parent = ntpath.dirname(p)
        if not parent or parent.rstrip("\\") == p:
            return "", ""
        if re.fullmatch(r"[A-Za-z]:", parent):
            parent += "\\"
        return parent, ntpath.basename(p)
    p = posixpath.normpath(path or "/")
    if p in ("/", "//"):
        return None, ""
    return posixpath.dirname(p) or "/", posixpath.basename(p)


def _home_of(folder, win):
    """The home folder `folder` is in — `C:\\Users\\<name>`, `/home/<name>`,
    `/Users/<name>` — or "" when it is in none. A file copied in there is given
    to that home's user, as a file they had made themselves would be."""
    if win:
        drive, rest = ntpath.splitdrive(folder)
        parts = [p for p in re.split(r"[\\/]+", rest) if p]
        if (re.fullmatch(r"[A-Za-z]:", drive or "") and len(parts) >= 2
                and parts[0].lower() == "users" and parts[1].lower() not in _HOME_SKIP):
            return f"{drive}\\{parts[0]}\\{parts[1]}"
        return ""
    parts = [p for p in folder.split("/") if p]
    if len(parts) >= 2 and parts[0] in ("home", "Users") and parts[1] != "Shared":
        return f"/{parts[0]}/{parts[1]}"
    return ""


def _ps(s):
    """A PowerShell single-quoted literal. PowerShell reads the typographic
    single quotes as quotes too, so they are doubled as well."""
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        s = s.replace(q, q + q)
    return "'" + s + "'"


def _sh(s):
    """A shell single-quoted literal."""
    return "'" + s.replace("'", "'\\''") + "'"


def _list_script(path, win):
    """Lists one folder: `@<the folder, as the host names it>`, then one
    `kind|size|modified|name` line per entry — or `!<why not>`. On Windows an
    empty path lists the drives."""
    if win:
        if not path:
            return ("'@'\n"
                    "Get-PSDrive -PSProvider FileSystem | ForEach-Object { 'd|||' + $_.Root }")
        return "\n".join([
            "try {",
            f"  $i = Get-Item -LiteralPath {_ps(path)} -Force -ErrorAction Stop",
            "  if (-not $i.PSIsContainer) { throw 'not a folder' }",
            "  '@' + $i.FullName",
            "  $ev = $null",
            "  $all = @(Get-ChildItem -LiteralPath $i.FullName -Force -ErrorAction SilentlyContinue -ErrorVariable ev)",
            "  if ($all.Count -eq 0 -and $ev) { '!' + $ev[0].Exception.Message }",
            "  foreach ($x in $all) {",
            "    if ($x.PSIsContainer) { $k = 'd'; $n = '' } else { $k = 'f'; $n = [string]$x.Length }",
            "    $k + '|' + $n + '|' + $x.LastWriteTime.ToString('yyyy-MM-dd HH:mm') + '|' + $x.Name",
            "  }",
            "} catch { '!' + $_.Exception.Message }",
        ])
    return "\n".join([
        f"p={_sh(path or '/')}",
        '[ -d "$p" ] || { echo "!$p: no such folder"; exit 0; }',
        'cd -- "$p" 2>/dev/null || { echo "!$p: permission denied"; exit 0; }',
        'echo "@$(pwd)"',
        "if find . -maxdepth 0 -printf '' >/dev/null 2>&1; then",
        "  find . -mindepth 1 -maxdepth 1 -printf '%Y|%s|%TY-%Tm-%Td %TH:%TM|%f\\n' 2>/dev/null",
        "else",
        "  for f in .[!.]* ..?* *; do",
        '    [ -e "$f" ] || [ -L "$f" ] || continue',
        '    if [ -d "$f" ]; then k=d; s=; else k=f; s=$(stat -c %s "$f" 2>/dev/null || stat -f %z "$f" 2>/dev/null); fi',
        "    printf '%s|%s|%s|%s\\n' \"$k\" \"$s\" \"$(date -r \"$f\" '+%Y-%m-%d %H:%M' 2>/dev/null)\" \"$f\"",
        "  done",
        "fi",
    ])


def _parse_listing(out):
    """A listing's answer: the folder as the host names it (None if it did not
    say), its entries, and why not, if it could not be listed."""
    where, entries, why = None, [], ""
    for line in out.splitlines():
        line = line.rstrip("\r")
        if line.startswith("@"):
            where = line[1:]
        elif line.startswith("!"):
            why = why or line[1:].strip()
        elif line.count("|") >= 3:
            kind, size, when, name = line.split("|", 3)
            if not name or name in (".", ".."):
                continue
            entries.append({
                "name": name,
                "dir": kind == "d",
                "size": _human(size) if kind != "d" and size.strip().isdigit() else "",
                "modified": when.strip(),
            })
    return where, _sorted(entries), why


def _delete_script(folder, names, win):
    """Deletes names in `folder`, printing one line per name, in order: `+` gone,
    `!why` not. A link is removed, never followed into: on Windows the walk is
    by hand, because Windows PowerShell's own recursive Remove-Item can go
    through a directory link and empty what it points at."""
    if win:
        return "\n".join([
            "$ErrorActionPreference = 'Stop'",
            "function Drop($p) {",
            "  $i = Get-Item -LiteralPath $p -Force",
            "  $link = [bool]($i.Attributes -band [IO.FileAttributes]::ReparsePoint)",
            "  if ($i.PSIsContainer -and -not $link) {",
            "    foreach ($c in @(Get-ChildItem -LiteralPath $p -Force)) { Drop $c.FullName }",
            "  }",
            "  if ($i.Attributes -band [IO.FileAttributes]::ReadOnly) {",
            "    $i.Attributes = $i.Attributes -bxor [IO.FileAttributes]::ReadOnly",
            "  }",
            "  $i.Delete()",
            "}",
            f"$d = {_ps(folder)}",
            "foreach ($n in @(" + ", ".join(_ps(n) for n in names) + ")) {",
            "  try { Drop (Join-Path $d $n); '+' }",
            "  catch { '!' + ($_.Exception.Message -replace '\\s+', ' ') }",
            "}",
        ])
    return "\n".join([
        f"d={_sh(folder)}",
        "for n in " + " ".join(_sh(n) for n in names) + "; do",
        '  t="$d/$n"',
        # As Windows says it, rather than rm -f's silence: it was not there.
        '  if [ ! -e "$t" ] && [ ! -L "$t" ]; then echo "!no such file or folder"; continue; fi',
        "  e=$(rm -rf -- \"$t\" 2>&1 | tr '\\n' ' ')",
        '  if [ -e "$t" ] || [ -L "$t" ]; then echo "!${e:-not removed}"; else echo "+"; fi',
        "done",
    ])


def _own_win(folder):
    """The lines that give `$t` to the user whose home folder `$h` is: its
    owner, and with full control of it — owning a file on Windows is not yet
    being allowed to do anything with it. A folder is given whole: everything
    in it has the same owner, and inherits the same rights. Prints `=owner` or
    `~why`."""
    return [
        "    if ($h) {",
        "      try {",
        # The account whose profile this is — the folder's name need not be
        # the account's (User.DOMAIN), the profile list says whose it is.
        "        $sid = $null",
        "        foreach ($k in Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList') {",
        "          if ((Get-ItemProperty -LiteralPath $k.PSPath).ProfileImagePath -eq $h) { $sid = $k.PSChildName; break }",
        "        }",
        "        if (-not $sid) { $sid = (New-Object System.Security.Principal.NTAccount((Split-Path $h -Leaf))).Translate([System.Security.Principal.SecurityIdentifier]).Value }",
        ("        $r = & icacls.exe $t /setowner ('*' + $sid) /T /C /Q 2>&1" if folder else
         "        $r = & icacls.exe $t /setowner ('*' + $sid) /Q 2>&1"),
        ("        if ($LASTEXITCODE -eq 0) { $r = & icacls.exe $t /grant ('*' + $sid + ':(OI)(CI)F') /Q 2>&1 }"
         if folder else
         "        if ($LASTEXITCODE -eq 0) { $r = & icacls.exe $t /grant ('*' + $sid + ':F') /Q 2>&1 }"),
        "        if ($LASTEXITCODE -eq 0) {",
        "          try { $o = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $o = $sid }",
        "          '=' + $o",
        "        } else { '~' + ($r -join ' ') }",
        "      } catch { '~' + $_.Exception.Message }",
        "    }",
    ]


def _own_sh(folder):
    """The same for a shell: `$t` to the owner of the home folder `$h`, who can
    then read and write it — and go into it, when it is a folder."""
    r = "-R " if folder else ""
    return [
        '  if [ -n "$h" ]; then',
        "    o=$(stat -c '%u:%g' \"$h\" 2>/dev/null || stat -f '%u:%g' \"$h\" 2>/dev/null)",
        "    n=$(stat -c '%U' \"$h\" 2>/dev/null || stat -f '%Su' \"$h\" 2>/dev/null)",
        f'    if [ -n "$o" ] && e=$(chown {r}"$o" "$t" 2>&1) && e=$(chmod {r}u+rwX "$t" 2>&1); '
        'then echo "=$n"; else echo "~${e:-no owner for $h}"; fi',
        "  fi",
    ]


def _place_script(dest, lib, name, home, win):
    """Renames the file `put` left in `dest` (`lib`) to its own name, unless the
    folder already has one by that name, and gives it to the home folder's user.
    Prints `+` placed or `?` already there or `!why`; then `=owner` or `~why`
    when there was a home folder to take the owner from."""
    if win:
        return "\n".join([
            f"$s = {_ps(ntpath.join(dest, lib))}; $t = {_ps(ntpath.join(dest, name))}; $h = {_ps(home)}",
            "if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue; '?' }",
            "else {",
            "  $ok = $true",
            f"  try {{ Rename-Item -LiteralPath $s -NewName {_ps(name)} -ErrorAction Stop }}",
            "  catch { $ok = $false; Remove-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue; '!' + $_.Exception.Message }",
            "  if ($ok) {",
            "    '+'",
            *_own_win(False),
            "  }",
            "}",
        ])
    return "\n".join([
        f"s={_sh(posixpath.join(dest, lib))}; t={_sh(posixpath.join(dest, name))}; h={_sh(home)}",
        'if [ -e "$t" ] || [ -L "$t" ]; then rm -f -- "$s"; echo "?"',
        'elif e=$(mv -- "$s" "$t" 2>&1); then',
        '  echo "+"',
        *_own_sh(False),
        'else rm -f -- "$s"; echo "!$e"; fi',
    ])


def _unpack_script(dest, lib, name, home, win):
    """Unpacks the archive `put` left in `dest` (`lib`) — it holds one folder,
    `name` — unless `dest` already has something by that name; deletes the
    archive either way, and gives the folder to the home folder's user. Prints
    what `_place_script` prints."""
    if win:
        return "\n".join([
            f"$s = {_ps(ntpath.join(dest, lib))}; $t = {_ps(ntpath.join(dest, name))}; $h = {_ps(home)}",
            "$ProgressPreference = 'SilentlyContinue'",
            "if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue; '?' }",
            "else {",
            "  $ok = $true",
            f"  try {{ Expand-Archive -LiteralPath $s -DestinationPath {_ps(dest)} -ErrorAction Stop }}",
            "  catch { $ok = $false; '!' + $_.Exception.Message }",
            "  Remove-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue",
            "  if ($ok -and -not (Test-Path -LiteralPath $t)) { $ok = $false; '!nothing was unpacked' }",
            "  if ($ok) {",
            "    '+'",
            *_own_win(True),
            "  }",
            "}",
        ])
    return "\n".join([
        f"s={_sh(posixpath.join(dest, lib))}; t={_sh(posixpath.join(dest, name))}; h={_sh(home)}",
        'if [ -e "$t" ] || [ -L "$t" ]; then rm -f -- "$s"; echo "?"',
        f'elif e=$(tar -xzf "$s" -C {_sh(dest)} 2>&1) && [ -d "$t" ]; then',
        '  rm -f -- "$s"; echo "+"',
        *_own_sh(True),
        'else rm -f -- "$s"; echo "!${e:-nothing was unpacked}"; fi',
    ])


def _pack(src, name, win, limit):
    """Folder `src` packed for the host, as tightly as the format allows: the
    path of the archive, in this PC's temporary folder, for the caller to
    delete. It holds one folder, `name`.

    A zip for Windows, which unpacks one with what it has (`Expand-Archive`);
    a gzipped tar elsewhere, where `tar` is always there and `unzip` often is
    not. Links are left out: what one points at is here, not on the host.
    Raises `ValueError(size)` as soon as the archive passes `limit`, rather
    than packing the rest of something that will not be sent.
    """
    fd, path = tempfile.mkstemp(prefix="limen-", suffix=".zip" if win else ".tgz")
    os.close(fd)

    def members():
        yield src, name, True
        for folder, dirs, files in os.walk(src):
            rel = os.path.relpath(folder, src)
            inside = name if rel == "." else name + "/" + rel.replace(os.sep, "/")
            for d in sorted(dirs):
                if not os.path.islink(os.path.join(folder, d)):
                    yield os.path.join(folder, d), inside + "/" + d, True
            # A link to a folder is not walked into either.
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
            for f in sorted(files):
                full = os.path.join(folder, f)
                if os.path.isfile(full) and not os.path.islink(full):
                    yield full, inside + "/" + f, False

    def checked():
        size = os.path.getsize(path)
        if size > limit:
            raise ValueError(size)

    try:
        if win:
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
                for full, arc, is_dir in members():
                    if is_dir:
                        z.writestr(arc + "/", b"")
                    else:
                        z.write(full, arc)
                        checked()
        else:
            def plain(info):
                # Root unpacks it, and would hand each file to whoever owned
                # it here: nobody's, then, and no setuid bit to carry across.
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode &= 0o777
                return info
            with tarfile.open(path, "w:gz", compresslevel=9) as z:
                for full, arc, is_dir in members():
                    z.add(full, arc, recursive=False, filter=plain)
                    checked()
        checked()
    except BaseException:
        os.remove(path)
        raise
    return path


def _chunks(names, build):
    """`names` in runs whose script fits in one runscript."""
    run = []
    for n in names:
        if run and len(build(run + [n]).encode("utf-8")) > _SCRIPT_MAX:
            yield run
            run = []
        run.append(n)
    if run:
        yield run
