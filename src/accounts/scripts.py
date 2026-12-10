"""The scripts that list a host's accounts and who is signed in, one per platform."""

from runscript import _scripts_for


# A machine has a few dozen accounts; a host that enumerates a whole directory
# has thousands, and the cap is for that one.
MAX_ROWS_PER_HOST = 500

# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one record per line:
#     acct|kind|id|name|full name|enabled|admin|last sign-in|profile used|home|shell
#     sess|user|state        a session: `active`, or `idle` for one nobody is at
#     console|user           who is at the machine itself
#     owner|user             who owns a running desktop (Windows)
# plus `#`-prefixed metadata lines. `enabled` and `admin` are 1, 0, or empty
# for "could not tell" — which is not the same answer as 0.
#
# A flat line format rather than JSON on purpose: RTR hands back stdout as
# loose text and truncates it, and a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character — one in here corrupts the
# command on the wire, so the Windows script escapes nothing and quotes with
# single quotes throughout.
# --------------------------------------------------------------------------- #

# Windows. The accounts are the local ones plus everybody with a profile here,
# which is how a domain or Entra account shows that it has used this machine.
#
# Administrators are read through ADSI, by SID, and not with
# Get-LocalGroupMember: that one fails for the whole group when a single member
# is an orphaned SID, and "nobody is an administrator" is the wrong answer to
# give for it.
#
# Sessions come from quser, read by shape and not by words — its State column
# is translated, but a session nobody is connected to has no session name, so
# the second word is its number. Home editions have no quser; the console user
# and the owners of the running desktops stand in for it.
#
# The function names are long on purpose: PowerShell resolves an alias before a
# function, so a short name can silently be something else.
_WIN = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
function Stamp($d) {
  if ($d) { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm') }
  return ''
}
function AcctRow($kind, $sid, $name, $full, $en, $last, $p) {
  $a = ''
  if ($adm.Count) { if ($adm[$sid]) { $a = '1' } else { $a = '0' } }
  $used = ''; $dir = ''
  if ($p) { $used = Stamp $p.LastUseTime; $dir = $p.LocalPath }
  Write-Output (@('acct', $kind, $sid, (Clean $name), (Clean $full), $en, $a,
                  (Stamp $last), $used, (Clean $dir), '') -join '|')
}
try {
$adm = @{}
$g = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
foreach ($m in @(([ADSI]('WinNT://./' + $g + ',group')).Invoke('Members'))) {
  try {
    $b = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
    $adm[(New-Object Security.Principal.SecurityIdentifier($b, 0)).Value] = 1
  } catch {}
}
if (-not $adm.Count) { Write-Output '#admins=unknown' }
$prof = @{}
foreach ($p in @(Get-CimInstance Win32_UserProfile -Filter 'Special=False')) { $prof[$p.SID] = $p }
$seen = @{}
$pc = $env:COMPUTERNAME
$lu = @(Get-LocalUser)
if ($lu.Count) {
  foreach ($u in $lu) {
    $s = $u.SID.Value; $seen[$s] = 1
    AcctRow 'local' $s ($pc + '\' + $u.Name) $u.FullName ([string][int][bool]$u.Enabled) $u.LastLogon $prof[$s]
  }
} else {
  Write-Output '#no-lastlogon'
  foreach ($u in @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True')) {
    $s = $u.SID; $seen[$s] = 1
    AcctRow 'local' $s ($pc + '\' + $u.Name) $u.FullName ([string][int](-not $u.Disabled)) $null $prof[$s]
  }
}
foreach ($s in @($prof.Keys)) {
  if ($seen[$s]) { continue }
  $n = ''
  try { $n = (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch {}
  if (-not $n) { $n = $s }
  AcctRow 'domain' $s $n '' '' $null $prof[$s]
}
foreach ($l in @(quser 2>$null | Select-Object -Skip 1)) {
  $w = @(($l -replace '^[ >]+', '') -split '\s+')
  if ($w.Count -ge 3) {
    $st = 'active'
    if ($w[1] -match '^\d+$') { $st = 'idle' }
    Write-Output ('sess|' + $w[0] + '|' + $st)
  }
}
$c = (Get-CimInstance Win32_ComputerSystem).UserName
if ($c) { Write-Output ('console|' + (Clean $c)) }
foreach ($e in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
  $o = Invoke-CimMethod -InputObject $e -MethodName GetOwner
  if ($o.User) { Write-Output ('owner|' + $o.Domain + '\' + $o.User) }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux. Every account the host can enumerate; the ones below UID_MIN are the
# services' and are marked so, not left out.
#
# An account counts as switched off when its shell refuses a sign-in or its
# password is locked on purpose — a `!` in front of a real hash. A bare `!` or
# `*` only means "no password", which is how root looks on most desktops and is
# not somebody having disabled it.
#
# Sessions come from logind, which knows whether one is in front of somebody;
# `who` stands in where there is no logind, and then every session reads as
# active.
_LINUX = r"""
echo '#begin'
exec 2>/dev/null
LIMIT=__LIMIT__
ADM=",$( (getent group sudo; getent group wheel; getent group admin) | cut -d: -f4 | tr '\n' ','),"
MIN=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs)
[ -n "$MIN" ] || MIN=1000
n=0
(getent passwd || cat /etc/passwd) | while IFS=: read -r u x uid gid gecos home shell; do
  [ -n "$u" ] || continue
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; break; fi
  kind=local
  if [ "$uid" -ne 0 ]; then
    if [ "$uid" -lt "$MIN" ] || [ "$uid" -ge 65534 ]; then kind=system; fi
  fi
  adm=0
  [ "$uid" -eq 0 ] && adm=1
  case "$ADM" in *,"$u",*) adm=1;; esac
  en=1
  case "$shell" in */nologin|*/false) en=0;; esac
  h=$(awk -F: -v u="$u" '$1==u{print $2}' /etc/shadow)
  case "$h" in '!'*'$'*) en=0;; esac
  last=''
  if [ "$kind" = local ]; then
    last=$(last -n 1 --time-format iso "$u" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}' | head -n 1 | tr T ' ')
  fi
  full=$(printf '%s' "$gecos" | cut -d, -f1 | tr '|' ' ')
  echo "acct|$kind|$uid|$u|$full|$en|$adm|$last||$home|$shell"
done
S=''
if command -v loginctl >/dev/null; then
  S=$(for s in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    loginctl show-session "$s" -p Name -p Active -p Class | awk -F= '{v[$1]=$2} END{ if (v["Class"]=="user" && v["Name"]!="") print "sess|" v["Name"] "|" (v["Active"]=="yes" ? "active" : "idle") }'
  done)
fi
[ -n "$S" ] || S=$(who | awk '{print "sess|" $1 "|active"}')
[ -n "$S" ] && echo "$S"
"""

# macOS. Accounts from the directory service; those under 500, or named with a
# leading underscore, are the system's. Who is at the machine is the owner of
# the console; `who` adds the terminal and remote sessions.
_MAC = r"""
echo '#begin'
exec 2>/dev/null
echo '#no-lastlogon'
LIMIT=__LIMIT__
n=0
dscl . list /Users UniqueID | while read -r u uid; do
  [ -n "$u" ] || continue
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; break; fi
  kind=local
  case "$u" in _*) kind=system;; esac
  if [ "$uid" -ne 0 ] && [ "$uid" -lt 500 ]; then kind=system; fi
  full=''; home=''; shell=''; adm=''; en=1
  if [ "$kind" = local ]; then
    full=$(id -F "$u" | tr '|' ' ')
    home=$(dscl . -read "/Users/$u" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')
    shell=$(dscl . -read "/Users/$u" UserShell | awk '{print $2}')
    adm=0
    dsmemberutil checkmembership -U "$u" -G admin | grep -q 'is a member' && adm=1
    [ "$uid" -eq 0 ] && adm=1
    case "$shell" in */nologin|*/false) en=0;; esac
    dscl . -read "/Users/$u" AuthenticationAuthority | grep -q DisabledUser && en=0
  else
    en=''
  fi
  echo "acct|$kind|$uid|$u|$full|$en|$adm|||$home|$shell"
done
c=$(stat -f%Su /dev/console)
[ -n "$c" ] && [ "$c" != root ] && echo "console|$c"
who | awk '{print "sess|" $1 "|idle"}'
"""


# The scripts to run on each OS, in order, as (label, body). Each says `#begin`
# first: the runner takes that as proof the script ran at all.
_PASSES = {
    "win": (("all", "_WIN"),),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that list the accounts of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
