"""The scripts that list what is running on a host, one per platform."""

from runscript import _scripts_for


# A busy server runs thousands of processes, so there is a cap, and when it
# bites the section says so.
MAX_ROWS_PER_HOST = 5000

# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one entry per line as
#     name|pid|ppid|parent|user|started|path|command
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

# Windows. `Get-CimInstance Win32_Process` carries the command line and the
# parent, which `Get-Process` does not — and the command line is most of the
# value here: a process named `powershell.exe` says nothing, its arguments say
# everything.
#
# The owner comes from a separate call per process, which on a busy host is
# hundreds of calls. It is asked for only while there is budget, because a slow
# scan that times out returns nothing at all, and a list without owners beats no
# list.
_WIN = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$n = 0
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
try {
$procs = @(Get-CimInstance Win32_Process)
# Owners are one call each. Past this many processes the machine is busy enough
# that the calls would cost more than the answer is worth.
$owners = $procs.Count -le 400
$names = @{}
foreach ($p in $procs) { $names[[string]$p.ProcessId] = (Clean $p.Name) }
foreach ($p in $procs) {
  $who = ''
  if ($owners) {
    $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
    if ($o -and $o.User) {
      $who = (Clean $o.Domain) + '\' + (Clean $o.User)
      $who = $who.TrimStart('\')
    }
  }
  $started = ''
  if ($p.CreationDate) { $started = $p.CreationDate.ToString('yyyy-MM-dd HH:mm:ss') }
  $ppid = [string]$p.ParentProcessId
  Emit (@((Clean $p.Name), [string]$p.ProcessId, $ppid, (Clean $names[$ppid]), $who,
          $started, (Clean $p.ExecutablePath), (Clean $p.CommandLine)) -join '|')
}
if (-not $owners) { Write-Output '#no-owners' }
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux. `ps` with an explicit format rather than the default columns, so the
# output does not depend on which `ps` the distribution ships.
#
# `args` must be last: it is the one field that contains spaces, so everything
# else is read by position and the remainder of the line is the command.
_LINUX = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
# `user:32=` rather than `user=`: the default column truncates a long name to
# eight characters and marks it with a `+`, which is not a username and cannot be
# searched for as one.
ps -eo pid=,ppid=,user:32=,lstart=,comm=,args= 2>/dev/null |
  awk -v lim="$LIMIT" '
    {
      pid = $1; ppid = $2; user = $3
      # lstart is five fields ("Mon Jan  1 00:00:00 2025"), fixed width in
      # fields even when the day is single-digit.
      started = $5 " " $6 " " $7 " " $8
      comm = $9
      args = ""
      for (i = 10; i <= NF; i++) args = args $i " "
      gsub(/\|/, " ", user); gsub(/\|/, " ", comm); gsub(/\|/, " ", args)
      if (++c > lim) { print "#truncated"; exit }
      # The executable path is not in ps output; the first word of args is the
      # closest thing, and is left to the parser to take.
      print comm "|" pid "|" ppid "||" user "|" started "||" args
    }'
# Parent names need the whole table first, so they are filled in on our side
# rather than by a second ps per process.
"""

# macOS. The same `ps`, which is BSD rather than GNU here — the format keywords
# used above are the ones both accept.
_MAC = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
ps -Ao pid=,ppid=,user=,lstart=,comm=,args= 2>/dev/null |
  awk -v lim="$LIMIT" '
    {
      pid = $1; ppid = $2; user = $3
      started = $5 " " $6 " " $7 " " $8
      comm = $9
      args = ""
      for (i = 10; i <= NF; i++) args = args $i " "
      gsub(/\|/, " ", user); gsub(/\|/, " ", comm); gsub(/\|/, " ", args)
      if (++c > lim) { print "#truncated"; exit }
      print comm "|" pid "|" ppid "||" user "|" started "||" args
    }'
"""


# The scripts to run on each OS, in order, as (label, body).
_PASSES = {
    "win": (("all", "_WIN"),),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that list the processes of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
