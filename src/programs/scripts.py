"""The scripts that list the programs installed on a host, one per platform."""

from runscript import _scripts_for


# A host can have a great many packages — a Linux server lists every library —
# so there is a cap, and when it bites the section says so.
MAX_ROWS_PER_HOST = 5000


# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one program per line as
#     source|name|version|publisher|scope|location|user
# plus `#`-prefixed metadata lines. A flat line format rather than JSON on
# purpose: RTR hands back stdout as loose text and truncates it, and a truncated
# JSON document is worth nothing while a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character — one in here corrupts the
# command on the wire, so the Windows script escapes nothing and quotes with
# single quotes throughout.
# --------------------------------------------------------------------------- #

# Windows: the three `Uninstall` views the local `programs` module reads, with
# the same filtering — no `DisplayName` means it is not in Add/Remove Programs,
# `SystemComponent` means it is part of the OS, an update `ReleaseType` is a
# patch rather than a product, and a `ParentKeyName` means it belongs to one.
#
# The per-user view is read out of **HKU, not HKCU**. RTR runs as SYSTEM, so
# HKCU is SYSTEM's own profile and contains none of the installs the person
# using the machine made — reading it would report "no per-user software" on
# every host in the fleet, which is wrong and looks like an answer. Every loaded
# user hive is walked instead, and each row carries the SID it came from.
_WIN = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
$n = 0
# Builds a line, or $null for an entry that is not a program. It must not write
# anything itself: in PowerShell a function's output stream IS its return value,
# so a Write-Output in here would be swallowed by the caller's if-condition
# rather than reaching stdout — which is exactly how this script came to return
# nothing at all on a real host.
function Row($src, $p, $scope, $who) {
  $name = Clean $p.DisplayName
  if (-not $name) { return $null }
  if ($p.SystemComponent -eq 1) { return $null }
  $rt = Clean $p.ReleaseType
  if ($rt -eq 'Update' -or $rt -eq 'Hotfix' -or $rt -eq 'Security Update') { return $null }
  if ($p.ParentKeyName) { return $null }
  return (@($src, $name, (Clean $p.DisplayVersion), (Clean $p.Publisher),
            $scope, (Clean $p.InstallLocation), $who) -join '|')
}
try {
$sub = @(
  '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  '\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
# Machine-wide, both the 64-bit and the 32-bit view.
foreach ($branch in $sub) {
  $root = 'HKLM:' + $branch
  if (-not (Test-Path $root)) { continue }
  foreach ($k in @(Get-ChildItem $root)) {
    if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
    $line = Row 'registry-uninstall' (Get-ItemProperty $k.PSPath) 'machine' ''
    if ($line) { Write-Output $line; $n = $n + 1 }
  }
}
# Per user: every loaded profile hive, by SID. The _Classes hives are per-user
# class registrations rather than profiles, so they are skipped.
New-PSDrive -Name HKUsers -PSProvider Registry -Root HKEY_USERS | Out-Null
foreach ($u in @(Get-ChildItem 'HKUsers:\')) {
  $sid = $u.PSChildName
  if ($sid -notlike 'S-1-5-21-*') { continue }
  if ($sid -like '*_Classes') { continue }
  $who = $sid
  try {
    $acct = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
    if ($acct) { $who = Clean $acct }
  } catch { }
  foreach ($branch in $sub) {
    $root = 'HKUsers:\' + $sid + $branch
    if (-not (Test-Path $root)) { continue }
    foreach ($k in @(Get-ChildItem $root)) {
      if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
      $line = Row 'registry-uninstall' (Get-ItemProperty $k.PSPath) 'user' $who
      if ($line) { Write-Output $line; $n = $n + 1 }
    }
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux: what the package managers know, the same four the local module asks.
# Each tool is given its own tab-separated format and rebuilt into our line
# format by one awk, so a stray `|` in a maintainer string cannot shift a row's
# fields — which is the only way this format can be corrupted.
_LINUX = r"""
# Nothing reaches this machine's screen: stderr goes nowhere for the whole
# script, so a package manager that is not installed is silence rather than a
# line in somebody's terminal.
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
tidy() {
  awk -F'\t' -v src="$1" -v scope="$2" '
    { for (i = 1; i <= NF; i++) { gsub(/\|/, " ", $i); gsub(/\r/, "", $i) }
      print src "|" $1 "|" $2 "|" $3 "|" scope "|" $4 "|" }'
}
# Every source into one stream, and the cap applied once at the end of it. Held
# inside tidy instead, the cap would be per package manager — a machine with
# dpkg and snap and flatpak would return three times what was asked for.
{
  if command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\t\n' | tidy dpkg system
  fi
  if command -v rpm >/dev/null 2>&1; then
    rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t\n' | tidy rpm system
  fi
  if command -v flatpak >/dev/null 2>&1; then
    flatpak list --app --columns=name,version,origin,installation | tidy flatpak app
  fi
  if command -v snap >/dev/null 2>&1; then
    snap list | awk 'NR > 1 { print $1 "\t" $2 "\t" $5 "\t" }' | tidy snap system
  fi
} | awk -v lim="$LIMIT" '{ if (++c > lim) { print "#truncated"; exit } print }' 
"""

# macOS: the application bundles `system_profiler` reports. "Obtained from"
# (Apple / Mac App Store / Identified Developer / Unknown) is carried as the
# publisher, because on a triage question it is the more useful of the two —
# an unsigned bundle is the thing worth seeing.
_MAC = r"""
exec 2>/dev/null
echo '#begin'

system_profiler SPApplicationsDataType 2>/dev/null | awk -v lim=__LIMIT__ '
  function flush() {
    if (name == "") return
    gsub(/\|/, " ", name); gsub(/\|/, " ", ver); gsub(/\|/, " ", src); gsub(/\|/, " ", loc)
    if (++c > lim) { print "#truncated"; exit }
    print "bundle|" name "|" ver "|" src "|app|" loc "|"
    name = ""; ver = ""; src = ""; loc = ""
  }
  /^ {4}[^ ].*:$/ { flush(); name = $0; sub(/^ */, "", name); sub(/:$/, "", name); next }
  /^ *Version: /       { ver = $0; sub(/.*Version: /, "", ver); next }
  /^ *Obtained from: / { src = $0; sub(/.*Obtained from: /, "", src); next }
  /^ *Location: /      { loc = $0; sub(/.*Location: /, "", loc); next }
  END { flush() }
'
"""


# The scripts to run on each OS, in order, as (label, body).
_PASSES = {
    "win": (("all", "_WIN"),),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that list the programs of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
