"""The scripts that list what starts by itself on a host, per platform."""

from runscript import _scripts_for


# Services and scheduled tasks run to hundreds on an ordinary machine, so there
# is a cap, and when it bites the section says so.
MAX_ROWS_PER_HOST = 5000


# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one entry per line as
#     source|name|command|location|scope|enabled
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

# Windows, in three passes. See `_PASSES` for why it is split rather than one
# script: each pass is a whole script of its own, preamble included.
_WIN_MACHINE_REGISTRY = r"""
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
function Row($src, $name, $cmd, $loc, $scope, $on) {
  return (@($src, (Clean $name), (Clean $cmd), (Clean $loc), $scope, $on) -join '|')
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
function Values($path, $src, $scope, $only) {
  if (-not (Test-Path $path)) { return }
  $k = Get-Item $path
  foreach ($v in $k.GetValueNames()) {
    if ($v -eq '') { continue }
    if ($only -and ($only -notcontains $v)) { continue }
    Emit (Row $src $v $k.GetValue($v) $path $scope '1')
  }
}
$runKeys = @(
  '\Software\Microsoft\Windows\CurrentVersion\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnceEx',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunServices',
  '\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
)
try {
foreach ($r in $runKeys) { Values ('HKLM:' + $r) 'run-key' 'system' $null }
Values 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'winlogon' 'system' @('Shell','Userinit','Taskman','AppSetup')
Values 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows' 'windows-load' 'system' @('Load','Run','AppInit_DLLs')
Values 'HKLM:\Software\Microsoft\Command Processor' 'cmd-autorun' 'system' @('AutoRun')

# Active Setup: a StubPath runs once per user at logon.
$as = 'HKLM:\Software\Microsoft\Active Setup\Installed Components'
if (Test-Path $as) {
  foreach ($c in @(Get-ChildItem $as)) {
    $stub = Clean (Get-ItemProperty $c.PSPath).StubPath
    if ($stub) { Emit (Row 'active-setup' $c.PSChildName $stub $c.Name 'system' '1') }
  }
}
# Image File Execution Options: a Debugger value hijacks the named program.
$ifeo = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
if (Test-Path $ifeo) {
  foreach ($e in @(Get-ChildItem $ifeo)) {
    $dbg = Clean (Get-ItemProperty $e.PSPath).Debugger
    if ($dbg) { Emit (Row 'image-hijack' $e.PSChildName $dbg $e.Name 'system' '1') }
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

_WIN_SERVICES_TASKS = r"""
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
function Row($src, $name, $cmd, $loc, $scope, $on) {
  return (@($src, (Clean $name), (Clean $cmd), (Clean $loc), $scope, $on) -join '|')
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
function Values($path, $src, $scope, $only) {
  if (-not (Test-Path $path)) { return }
  $k = Get-Item $path
  foreach ($v in $k.GetValueNames()) {
    if ($v -eq '') { continue }
    if ($only -and ($only -notcontains $v)) { continue }
    Emit (Row $src $v $k.GetValue($v) $path $scope '1')
  }
}
$runKeys = @(
  '\Software\Microsoft\Windows\CurrentVersion\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnceEx',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunServices',
  '\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
)
try {
# Services and drivers set to start automatically (Start = 2). Disabled ones are
# reported too, as not-enabled: a disabled service that should not exist is still
# worth seeing.
$svc = 'HKLM:\System\CurrentControlSet\Services'
if (Test-Path $svc) {
  foreach ($e in @(Get-ChildItem $svc)) {
    $p = Get-ItemProperty $e.PSPath
    if ($null -eq $p.Start) { continue }
    if ($p.Start -ne 2 -and $p.Start -ne 4) { continue }
    $on = '1'
    if ($p.Start -eq 4) { $on = '0' }
    $path = Clean $p.ImagePath
    if (-not $path) { $path = Clean $p.ServiceDll }
    Emit (Row 'service' $e.PSChildName $path $e.Name 'system' $on)
  }
}
# Scheduled tasks. Get-ScheduledTask carries the state, the action and the
# principal, none of which reading the task XML off disk gives you.
#
# The account the task runs as goes in the scope, because "a task exists" and "a
# task runs as SYSTEM" are different findings, and the second is the one worth
# reading first. A hidden task is called out the same way: hiding is not a
# feature anybody legitimate needs.
foreach ($t in @(Get-ScheduledTask)) {
  $on = '1'
  if ($t.State -eq 'Disabled') { $on = '0' }
  $act = ''
  foreach ($a in @($t.Actions)) {
    if ($a.Execute) { $act = (Clean $a.Execute) + ' ' + (Clean $a.Arguments) }
    if ($a.ClassId) { $act = 'com: ' + (Clean $a.ClassId) }
  }
  $who = ''
  if ($t.Principal) {
    $who = Clean $t.Principal.UserId
    if (-not $who) { $who = Clean $t.Principal.GroupId }
  }
  $scope = 'system'
  if ($who) { $scope = 'user:' + $who }
  $name = Clean $t.TaskName
  if ($t.Settings -and $t.Settings.Hidden) { $name = $name + ' (hidden)' }
  Emit (Row 'scheduled-task' $name $act ($t.TaskPath) $scope $on)
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

_WIN_PER_USER = r"""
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
function Row($src, $name, $cmd, $loc, $scope, $on) {
  return (@($src, (Clean $name), (Clean $cmd), (Clean $loc), $scope, $on) -join '|')
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
function Values($path, $src, $scope, $only) {
  if (-not (Test-Path $path)) { return }
  $k = Get-Item $path
  foreach ($v in $k.GetValueNames()) {
    if ($v -eq '') { continue }
    if ($only -and ($only -notcontains $v)) { continue }
    Emit (Row $src $v $k.GetValue($v) $path $scope '1')
  }
}
$runKeys = @(
  '\Software\Microsoft\Windows\CurrentVersion\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\RunOnceEx',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
  '\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
  '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
  '\Software\Microsoft\Windows\CurrentVersion\RunServices',
  '\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
)
try {
# Per-user: every loaded profile hive, by SID. The _Classes hives are class
# registrations rather than profiles, so they are skipped.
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
  foreach ($r in $runKeys) { Values ('HKUsers:\' + $sid + $r) 'run-key' ('user:' + $who) $null }
  Values ('HKUsers:\' + $sid + '\Software\Microsoft\Windows NT\CurrentVersion\Windows') 'windows-load' ('user:' + $who) @('Load','Run')
  Values ('HKUsers:\' + $sid + '\Software\Microsoft\Command Processor') 'cmd-autorun' ('user:' + $who) @('AutoRun')
}
# Startup folders: the all-users one, and every profile's own.
$folders = @()
if ($env:ProgramData) {
  $folders += , @(($env:ProgramData + '\Microsoft\Windows\Start Menu\Programs\StartUp'), 'system')
}
$users = 'C:\Users'
if ($env:SystemDrive) { $users = $env:SystemDrive + '\Users' }
if (Test-Path $users) {
  foreach ($d in @(Get-ChildItem $users -Directory)) {
    $folders += , @(($d.FullName + '\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'), ('user:' + $d.Name))
  }
}
foreach ($f in $folders) {
  if (-not (Test-Path $f[0])) { continue }
  foreach ($item in @(Get-ChildItem $f[0] -File)) {
    if ($item.Name -eq 'desktop.ini') { continue }
    Emit (Row 'startup-folder' $item.BaseName $item.FullName $f[0] $f[1] '1')
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""


# Linux: the three the local module reads — systemd, XDG autostart, cron — plus
# rc.local, which is old but still where things get parked.
#
# Per-user XDG and per-user crontabs are read from every home and from the cron
# spool rather than from the invoking user's, for the same reason as the Windows
# hives: RTR runs as root, and root's own autostart is not the question.
_WIN_DEEP_REGISTRY = r"""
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
function Row($src, $name, $cmd, $loc, $scope, $on) {
  return (@($src, (Clean $name), (Clean $cmd), (Clean $loc), $scope, $on) -join '|')
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
function Values($path, $src, $scope, $only) {
  if (-not (Test-Path $path)) { return }
  $k = Get-Item $path
  foreach ($v in $k.GetValueNames()) {
    if ($v -eq '') { continue }
    if ($only -and ($only -notcontains $v)) { continue }
    Emit (Row $src $v $k.GetValue($v) $path $scope '1')
  }
}
try {
# ---- registry autostarts that are not the Run keys -------------------------- #
# These are where persistence actually lives once it is trying not to be found:
# a DLL loaded into every process, a package the security subsystem loads at
# boot, a print monitor driver. All of them are empty or fixed on a clean host,
# which is what makes printing them worth the lines.
function Multi($path, $name, $src) {
  if (-not (Test-Path $path)) { return }
  $v = (Get-ItemProperty $path).$name
  if (-not $v) { return }
  foreach ($one in @($v)) {
    $one = Clean $one
    if ($one) { Emit (Row $src $name $one $path 'system' '1') }
  }
}
$sm = 'HKLM:\System\CurrentControlSet\Control\Session Manager'
Multi $sm 'BootExecute' 'boot-execute'
Multi $sm 'AppCertDlls' 'appcert-dll'
Multi ($sm + '\AppCertDlls') 'AppCertDlls' 'appcert-dll'
Values ($sm + '\AppCertDlls') 'appcert-dll' 'system' $null
$lsa = 'HKLM:\System\CurrentControlSet\Control\Lsa'
Multi $lsa 'Security Packages' 'lsa-package'
Multi $lsa 'Authentication Packages' 'lsa-package'
Multi $lsa 'Notification Packages' 'lsa-package'
Multi ($lsa + '\OSConfig') 'Security Packages' 'lsa-package'
# Winlogon Notify: a DLL told about every logon. Legacy, and still honoured.
$nfy = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify'
if (Test-Path $nfy) {
  foreach ($e in @(Get-ChildItem $nfy)) {
    $dll = Clean (Get-ItemProperty $e.PSPath).DllName
    if ($dll) { Emit (Row 'winlogon-notify' $e.PSChildName $dll $e.Name 'system' '1') }
  }
}
# Print monitors and providers load into the spooler, which runs as SYSTEM.
foreach ($base in @('HKLM:\System\CurrentControlSet\Control\Print\Monitors',
                    'HKLM:\System\CurrentControlSet\Control\Print\Providers')) {
  if (-not (Test-Path $base)) { continue }
  foreach ($e in @(Get-ChildItem $base)) {
    $drv = Get-ItemProperty $e.PSPath
    $d = Clean $drv.Driver
    if (-not $d) { $d = Clean $drv.Name }
    if ($d) { Emit (Row 'print-monitor' $e.PSChildName $d $e.Name 'system' '1') }
  }
}
# Browser helper objects load into anything hosting the web control.
$bho = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects'
if (Test-Path $bho) {
  foreach ($e in @(Get-ChildItem $bho)) {
    $clsid = $e.PSChildName
    $dll = ''
    foreach ($r in @('HKLM:\Software\Classes\CLSID\', 'HKLM:\Software\Classes\WOW6432Node\CLSID\')) {
      $ip = $r + $clsid + '\InprocServer32'
      if (Test-Path $ip) { $dll = Clean (Get-Item $ip).GetValue('') }
      if ($dll) { break }
    }
    Emit (Row 'browser-helper' $clsid $dll $e.Name 'system' '1')
  }
}
# Group Policy logon/startup scripts, and the Terminal Server initial program.
foreach ($when in @('Startup', 'Logon', 'Shutdown', 'Logoff')) {
  $gp = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts\' + $when
  if (-not (Test-Path $gp)) { continue }
  foreach ($e in @(Get-ChildItem $gp -Recurse)) {
    $sc = Clean (Get-ItemProperty $e.PSPath).Script
    if ($sc) { Emit (Row 'gp-script' $when $sc $e.Name 'system' '1') }
  }
}
Values 'HKLM:\System\CurrentControlSet\Control\Terminal Server\Wds\rdpwd' 'terminal-server' 'system' @('StartupPrograms')
Values 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'safeboot-shell' 'system' @('AlternateShell')
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

_WIN_WMI = r"""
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
function Row($src, $name, $cmd, $loc, $scope, $on) {
  return (@($src, (Clean $name), (Clean $cmd), (Clean $loc), $scope, $on) -join '|')
}
function Emit($line) {
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output $line
}
function Values($path, $src, $scope, $only) {
  if (-not (Test-Path $path)) { return }
  $k = Get-Item $path
  foreach ($v in $k.GetValueNames()) {
    if ($v -eq '') { continue }
    if ($only -and ($only -notcontains $v)) { continue }
    Emit (Row $src $v $k.GetValue($v) $path $scope '1')
  }
}
try {
# ---- WMI event subscriptions ------------------------------------------------ #
# A filter bound to a consumer is a scheduler in every respect that matters: it
# runs a command when something happens, it survives reboots, it lives in the
# CIM repository rather than on disk, and it appears in no autoruns list that
# only reads the registry and the task store. Close to absent on a clean host,
# which is why an entry here is worth more than most.
$ns = 'root\Subscription'
foreach ($b in @(Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding)) {
  $consumer = Clean $b.Consumer
  $filter = Clean $b.Filter
  $query = ''
  $cmd = ''
  foreach ($f in @(Get-WmiObject -Namespace $ns -Class __EventFilter)) {
    if ($consumer -and ($filter -like ('*' + $f.Name + '*'))) { $query = Clean $f.Query }
  }
  foreach ($c in @(Get-WmiObject -Namespace $ns -Class CommandLineEventConsumer)) {
    if ($consumer -like ('*' + $c.Name + '*')) {
      $cmd = (Clean $c.ExecutablePath) + ' ' + (Clean $c.CommandLineTemplate)
    }
  }
  foreach ($c in @(Get-WmiObject -Namespace $ns -Class ActiveScriptEventConsumer)) {
    if ($consumer -like ('*' + $c.Name + '*')) {
      $cmd = 'script: ' + (Clean $c.ScriptFileName) + ' ' + (Clean $c.ScriptText)
    }
  }
  if (-not $cmd) { $cmd = $consumer }
  Emit (Row 'wmi-subscription' $filter $cmd $query 'system' '1')
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""


_LINUX = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
n=0
emit() {
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" "$6"
}
clean() { printf '%s' "$1" | tr -d '|' | tr -d '\r\n'; }

# systemd: enabled units of the kinds that start something. A .timer has no
# ExecStart of its own — it triggers another unit on a schedule — so for those
# the schedule and the unit it fires are the command, which is the useful answer.
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-unit-files --state=enabled --type=service,timer,socket,path \
      --no-legend --no-pager 2>/dev/null |
    while read -r unit state _rest; do
      [ -n "$unit" ] || continue
      body=$(systemctl cat "$unit" 2>/dev/null)
      what=$(printf '%s' "$body" | sed -n 's/^ExecStart=//p' | head -1)
      src=systemd
      case "$unit" in
        *.timer)
          src=systemd-timer
          when=$(printf '%s' "$body" | sed -n 's/^OnCalendar=//p' | head -1)
          [ -n "$when" ] || when=$(printf '%s' "$body" | sed -n 's/^OnBootSec=//p' | head -1)
          fires=$(printf '%s' "$body" | sed -n 's/^Unit=//p' | head -1)
          [ -n "$fires" ] || fires=$(printf '%s' "$unit" | sed 's/\.timer$/.service/')
          what="$when -> $fires"
          ;;
      esac
      emit "$src" "$(clean "$unit")" "$(clean "$what")" "$(clean "$unit")" system 1
    done
fi

# at: one-off jobs queued for later. atq lists them; at -c prints the body, whose
# last non-empty line is the command itself.
if command -v atq >/dev/null 2>&1; then
  atq 2>/dev/null | while read -r job rest; do
    [ -n "$job" ] || continue
    cmd=$(at -c "$job" 2>/dev/null | grep -v '^[[:space:]]*$' | tail -1)
    emit at "job $(clean "$job")" "$(clean "$cmd")" "$(clean "$rest")" system 1
  done
fi

# anacron: catches up on jobs the machine was off for.
if [ -f /etc/anacrontab ]; then
  grep -v '^[[:space:]]*#' /etc/anacrontab 2>/dev/null | grep -v '^[[:space:]]*$' |
    grep -v '^[A-Z_]*=' | while read -r line; do
      emit anacron "$(clean "$(printf '%s' "$line" | awk '{print $3}')")" \
           "$(clean "$line")" /etc/anacrontab system 1
    done
fi

# XDG autostart: the system-wide directories, then every home.
for dir in /etc/xdg/autostart /usr/share/gnome/autostart; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*.desktop; do
    [ -f "$f" ] || continue
    nm=$(sed -n 's/^Name=//p' "$f" | head -1)
    ex=$(sed -n 's/^Exec=//p' "$f" | head -1)
    hidden=$(sed -n 's/^Hidden=//p' "$f" | head -1)
    on=1
    [ "$hidden" = "true" ] && on=0
    emit xdg-autostart "$(clean "${nm:-$(basename "$f")}")" "$(clean "$ex")" "$(clean "$f")" system "$on"
  done
done
for home in /home/* /root; do
  [ -d "$home/.config/autostart" ] || continue
  who=$(basename "$home")
  for f in "$home"/.config/autostart/*.desktop; do
    [ -f "$f" ] || continue
    nm=$(sed -n 's/^Name=//p' "$f" | head -1)
    ex=$(sed -n 's/^Exec=//p' "$f" | head -1)
    hidden=$(sed -n 's/^Hidden=//p' "$f" | head -1)
    on=1
    [ "$hidden" = "true" ] && on=0
    emit xdg-autostart "$(clean "${nm:-$(basename "$f")}")" "$(clean "$ex")" "$(clean "$f")" "user:$who" "$on"
  done
done

# cron: the system table, the drop-in directory, the run-parts directories, and
# every user's spool.
for f in /etc/crontab /etc/cron.d/*; do
  [ -f "$f" ] || continue
  grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -v '^[[:space:]]*$' |
    while read -r line; do
      emit cron "$(clean "$f")" "$(clean "$line")" "$(clean "$f")" system 1
    done
done
for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    emit cron "$(clean "$(basename "$f")")" "$(clean "$f")" "$(clean "$dir")" system 1
  done
done
for spool in /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$spool" ] || continue
  who=$(basename "$spool")
  grep -v '^[[:space:]]*#' "$spool" 2>/dev/null | grep -v '^[[:space:]]*$' |
    while read -r line; do
      emit cron "$(clean "$who")" "$(clean "$line")" "$(clean "$spool")" "user:$who" 1
    done
done

# rc.local: only when it is there and executable, which is the only way it runs.
if [ -x /etc/rc.local ]; then
  emit rc-local rc.local /etc/rc.local /etc/rc.local system 1
fi
"""

# macOS: launch agents and daemons, which is where nearly everything persists.
# Apple's own bundled ones under /System are skipped — they are the baseline on
# every Mac, and listing them buries the handful that are not.
_MAC = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
n=0
emit() {
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" "$6"
}
clean() { printf '%s' "$1" | tr -d '|' | tr -d '\r\n'; }
scan_dir() {
  [ -d "$1" ] || return
  for f in "$1"/*.plist; do
    [ -f "$f" ] || continue
    lbl=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$f" 2>/dev/null)
    prg=$(/usr/libexec/PlistBuddy -c 'Print :Program' "$f" 2>/dev/null)
    if [ -z "$prg" ]; then
      prg=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$f" 2>/dev/null)
    fi
    dis=$(/usr/libexec/PlistBuddy -c 'Print :Disabled' "$f" 2>/dev/null)
    on=1
    [ "$dis" = "true" ] && on=0
    emit "$2" "$(clean "${lbl:-$(basename "$f" .plist)}")" "$(clean "$prg")" "$(clean "$f")" "$3" "$on"
  done
}
for dir in /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly; do
  [ -d "$dir" ] || continue
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    emit periodic "$(clean "$(basename "$f")")" "$(clean "$f")" "$(clean "$dir")" system 1
  done
done
scan_dir /Library/LaunchDaemons launch-daemon system
scan_dir /Library/LaunchAgents launch-agent system
for home in /Users/*; do
  [ -d "$home/Library/LaunchAgents" ] || continue
  scan_dir "$home/Library/LaunchAgents" launch-agent "user:$(basename "$home")"
done
if [ -x /etc/rc.common ]; then
  emit rc-common rc.common /etc/rc.common /etc/rc.common system 1
fi
"""


# The scripts to run on each OS, in order, as (label, body).
#
# Windows is five scripts rather than one, and not for tidiness: a
# `runscript -Raw` command travels as one string in a REST body, and that string
# is not unbounded — a refused script comes back as empty output, which is
# indistinguishable from a machine with nothing to report. Splitting also buys
# failure granularity: if reading the scheduled tasks trips over one bad task,
# the Run keys have already been returned.
_PASSES = {
    "win": (("machine registry", "_WIN_MACHINE_REGISTRY"),
            ("deep registry", "_WIN_DEEP_REGISTRY"),
            ("services and tasks", "_WIN_SERVICES_TASKS"),
            ("wmi subscriptions", "_WIN_WMI"),
            ("per-user", "_WIN_PER_USER")),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that list the autostarts of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
