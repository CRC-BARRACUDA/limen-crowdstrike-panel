"""Whether the program an autostart points at is signed, asked of the host.

An autorun list is a list of things that will run without being asked. The
question a reader has about each one is "should this be here", and a signature
is the cheapest evidence there is: a Microsoft-signed service in `System32` is
boring, and an unsigned executable in a user's `AppData` folder launched from a
`Run` key is where an investigation starts.

Windows only. Linux and macOS have no Authenticode, and answering with an empty
column there would read as "unsigned".
"""

import re

from runscript import MAX_SCRIPT_BYTES, _ready


VALID = "valid"
UNSIGNED = "unsigned"
# Signed, and the signature does not hold: altered since, or a chain the host
# does not trust.
INVALID = "invalid"
# The check itself did not answer. Deliberately not `unsigned`.
UNKNOWN = "unknown"
# The entry names a file that is not on the host's disk. Usually leftovers —
# and also somewhere a file can be put to have it loaded.
MISSING = "missing"

_EXT = (".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".bat", ".cmd")
_PROGRAM = re.compile(r"^(.+?\.(?:exe|dll|sys|ocx|cpl|scr|bat|cmd))(?=[\s,]|$)", re.I)

# The host resolves each candidate the way the local autoruns module does — as
# written, then cut at each space from the right, then looked up in System32,
# the Windows folder and PATH when it is a bare name — and asks about the file
# it finds. One line back per candidate, by its number: `#sig=n|status|type|signer`.
# A `#` line, so that the parser of the entries themselves passes over it.
#
# The function has a long name on purpose. PowerShell looks a command up among
# its aliases before its functions, and the short names are taken: one called
# `R` was never run — `r` is Invoke-History — so every file came back as not
# found.
_VERIFY = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$r = $env:SystemRoot
function FindFile($c) {
  $a = @($c)
  $w = $c.Split(' ')
  for ($i = $w.Count - 1; $i -ge 1; $i--) { $a += ($w[0..($i - 1)] -join ' ') }
  foreach ($x in $a) {
    $x = [Environment]::ExpandEnvironmentVariables($x.Trim().Trim('"').TrimEnd(',', ' '))
    if ($x.StartsWith('\??\')) { $x = $x.Substring(4) }
    if ($x -like '\SystemRoot\*') { $x = $r + $x.Substring(11) }
    if ($x -like 'system32\*') { $x = $r + '\' + $x }
    if (-not $x) { continue }
    if (Test-Path -LiteralPath $x -PathType Leaf) { return $x }
    if ($x -notmatch '[\\/:]') {
      foreach ($d in @(($r + '\System32'), $r) + ($env:Path -split ';')) {
        if ($d -and (Test-Path -LiteralPath ($d + '\' + $x) -PathType Leaf)) { return ($d + '\' + $x) }
      }
    }
  }
}
$n = __FIRST__
foreach ($c in @(__LIST__)) {
  $st = 'Missing'; $k = ''; $who = ''
  $f = FindFile $c
  if ($f) {
    $s = $null; $s = Get-AuthenticodeSignature -LiteralPath $f
    $st = 'UnknownError'
    if ($s) {
      $st = [string]$s.Status; $k = [string]$s.SignatureType
      if ($s.SignerCertificate) { $who = [string]$s.SignerCertificate.GetNameInfo('SimpleName', $false) }
    }
  }
  Write-Output ('#sig=' + $n + '|' + $st + '|' + $k + '|' + (($who -replace '[\r\n\|]', ' ').Trim()))
  $n++
}
"""


def names_a_file(command):
    """Whether a command names a file at all, as opposed to something else.

    `BootExecute` holds `autocheck autochk *`, an LSA package is a bare module
    name, an Active Setup `StubPath` is sometimes only arguments. Calling any of
    those "file not found" would be a confident false alarm — so only something
    with a backslash or an executable extension is judged on whether it exists.
    """
    c = command.strip().strip('"').lower()
    head = c.split()[0] if c.split() else ""
    return bool(head) and ("\\" in head or head.endswith(_EXT))


def candidate(command):
    """What to ask the host about for this command, or "" when nothing can be.

    The program rather than the whole line: a dozen services run
    `svchost.exe -k …`, and that is one file to check, once.
    """
    c = (command or "").strip()
    if c.startswith('"'):
        c = c[1:].split('"')[0]
    else:
        c = c.split(",")[0]
        named = _PROGRAM.match(c)
        if named:
            c = named.group(1)
    c = c.strip()
    # A backtick would end the RTR block the script travels in, and a control
    # character has no business in a path: neither is sent.
    if not c or len(c) > 260 or "`" in c or any(ord(ch) < 32 for ch in c):
        return ""
    return c


def verify_passes(candidates):
    """The passes that ask about `candidates`, as many to a script as fit."""
    def script(first, items):
        quoted = ", ".join("'" + x.replace("'", "''") + "'" for x in items)
        return _VERIFY.replace("__FIRST__", str(first)).replace("__LIST__", quoted)

    passes, first, held = [], 0, []
    for i, c in enumerate(candidates):
        if held and len(script(first, held + [c]).encode("utf-8")) > MAX_SCRIPT_BYTES - 300:
            passes.append(_ready(f"signatures {len(passes) + 1}", "Windows", script(first, held)))
            first, held = i, []
        held.append(c)
    if held:
        passes.append(_ready(f"signatures {len(passes) + 1}", "Windows", script(first, held)))
    return passes


def verdicts(stdout):
    """`{number: (status, where the signature is, signer)}` from the `#sig=` lines."""
    out = {}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("#sig="):
            continue
        parts = line[5:].split("|", 3)
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        signer = parts[3].strip()
        out[int(parts[0])] = (_classify(parts[1].strip(), signer),
                              {"Catalog": "catalog", "Embedded": "embedded"}.get(parts[2].strip(), ""),
                              signer)
    return out


def _classify(status, signer):
    """What a file's signature amounts to, from the status and who signed it.

    `Get-AuthenticodeSignature` reports an untrusted chain as `UnknownError`,
    with the reason only in the message. The signer tells the two apart: if a
    certificate was read, the check ran and the signature did not stand up.
    """
    word = {"Valid": VALID, "NotSigned": UNSIGNED, "Missing": MISSING,
            "HashMismatch": INVALID, "NotTrusted": INVALID,
            "NotSupportedFileFormat": INVALID}.get(status, UNKNOWN)
    return INVALID if word == UNKNOWN and signer else word


def publisher(row, t):
    """What the publisher column says: who signed the program, and whether that
    signature holds — `(Verified) Microsoft Corporation`.

    Both halves, because either alone misleads: a name on its own reads as an
    assurance, and "not verified" on its own throws away who claims to have made
    the thing. Empty when there was nothing to check.
    """
    status = row.get("signature") or ""
    if not status:
        return ""
    if status == MISSING:
        return t("sig.missing")
    mark = t({VALID: "sig.verified", UNKNOWN: "sig.not_checked"}.get(status, "sig.not_verified"))
    return f"{mark} {row['signer']}" if row.get("signer") else mark
