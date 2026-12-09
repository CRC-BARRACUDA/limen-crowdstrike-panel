"""The scripts that read what a host is — system, OS, hardware — one set per platform."""

from runscript import _scripts_for


# A scan of a large fleet returns a lot of rows, and every one of them crosses
# the RTR response, this process, and the UI — so there is a cap per host.
#
# Set far higher than the device list's, because the shape of the data is
# different: a host has a handful of physical interfaces and can have hundreds of
# virtual ones — container veths, tunnels, VPN adapters — and on a container host
# that is the whole list. Generous enough that the cap is a guard rather than a
# limit, and when it does bite the host says so on its own row.
MAX_ROWS_PER_HOST = 5000


# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one entry per line as
#     section|item|value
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

# Windows, in two passes: what the machine *is*, then what is *in* it.
#
# Split because the second half is the slow one — a host that refuses or times
# out on the hardware walk still returns its OS and serial, which is most of what
# anyone asks for — and because one script covering both crowds what a
# `runscript -Raw` command can carry.
_WIN_PRE = r"""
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
function Say($section, $key, $value) {
  $v = Clean $value
  if (-not $v) { return }
  if ($script:n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $script:n = $script:n + 1
  Write-Output ($section + '|' + (Clean $key) + '|' + $v)
}
function GB($bytes) {
  if (-not $bytes) { return '' }
  return ('{0:N1} GB' -f ($bytes / 1GB))
}
"""


_WIN_SYSTEM = _WIN_PRE + r"""
try {
$cs = Get-CimInstance Win32_ComputerSystem
$csp = Get-CimInstance Win32_ComputerSystemProduct
$os = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$bb = Get-CimInstance Win32_BaseBoard
Say 'system' 'Manufacturer' $cs.Manufacturer
Say 'system' 'Model' $cs.Model
Say 'system' 'Serial number' $csp.IdentifyingNumber
Say 'system' 'UUID' $csp.UUID
Say 'system' 'Domain' $cs.Domain
Say 'system' 'Logged in' $cs.UserName
Say 'system' 'Memory installed' (GB $cs.TotalPhysicalMemory)
Say 'os' 'Name' $os.Caption
Say 'os' 'Version' ($os.Version + ' build ' + $os.BuildNumber)
Say 'os' 'Architecture' $os.OSArchitecture
Say 'os' 'System drive' $os.SystemDrive
if ($os.InstallDate) { Say 'os' 'Installed' $os.InstallDate.ToString('yyyy-MM-dd HH:mm') }
if ($os.LastBootUpTime) {
  Say 'os' 'Last boot' $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
  $up = (Get-Date) - $os.LastBootUpTime
  Say 'os' 'Uptime' ('{0}d {1}h {2}m' -f $up.Days, $up.Hours, $up.Minutes)
}
Say 'firmware' 'BIOS vendor' $bios.Manufacturer
Say 'firmware' 'BIOS version' $bios.SMBIOSBIOSVersion
Say 'firmware' 'BIOS serial' $bios.SerialNumber
Say 'firmware' 'Board' ((Clean $bb.Manufacturer) + ' ' + (Clean $bb.Product))
Say 'firmware' 'Board serial' $bb.SerialNumber
$sb = Confirm-SecureBootUEFI
if ($null -ne $sb) { Say 'firmware' 'Secure Boot' $sb }
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""


_WIN_HARDWARE = _WIN_PRE + r"""
try {
foreach ($c in @(Get-CimInstance Win32_Processor)) {
  Say 'cpu' 'Model' $c.Name
  Say 'cpu' 'Socket' $c.SocketDesignation
  Say 'cpu' 'Cores' ((Clean $c.NumberOfCores) + ' physical, ' + (Clean $c.NumberOfLogicalProcessors) + ' logical')
  Say 'cpu' 'Max clock' ((Clean $c.MaxClockSpeed) + ' MHz')
}
foreach ($m in @(Get-CimInstance Win32_PhysicalMemory)) {
  $what = (GB $m.Capacity)
  if ($m.Speed) { $what = $what + ' @ ' + (Clean $m.Speed) + ' MHz' }
  if ($m.Manufacturer) { $what = $what + ' ' + (Clean $m.Manufacturer) }
  if ($m.PartNumber) { $what = $what + ' ' + (Clean $m.PartNumber) }
  if ($m.SerialNumber) { $what = $what + ' SN ' + (Clean $m.SerialNumber) }
  Say 'memory' (Clean $m.DeviceLocator) $what
}
foreach ($d in @(Get-CimInstance Win32_DiskDrive)) {
  $what = (Clean $d.Model) + ' ' + (GB $d.Size)
  if ($d.SerialNumber) { $what = $what + ' SN ' + (Clean $d.SerialNumber) }
  if ($d.InterfaceType) { $what = $what + ' (' + (Clean $d.InterfaceType) + ')' }
  Say 'disk' (Clean $d.DeviceID) $what
}
foreach ($g in @(Get-CimInstance Win32_VideoController)) {
  Say 'display' (Clean $g.Name) ('driver ' + (Clean $g.DriverVersion))
  Say 'about' 'gpu' $g.Name
}
# Device specifications, as Settings shows them. Raw values only: the module
# formats them in the user's language, and Windows translates its own words.
Say 'about' 'name' $env:COMPUTERNAME
$p = @(Get-CimInstance Win32_Processor)[0]
Say 'about' 'cpu' $p.Name
Say 'about' 'cpu_arch' $p.Architecture
$mhz = (Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0').'~MHz'
if (-not $mhz) { $mhz = $p.MaxClockSpeed }
Say 'about' 'cpu_mhz' $mhz
$ram = 0.0
foreach ($m in @(Get-CimInstance Win32_PhysicalMemory)) { $ram += [double]$m.Capacity }
Say 'about' 'ram_installed' $ram
Say 'about' 'ram_usable' (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
$size = 0.0; $free = 0.0
foreach ($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) { $size += [double]$v.Size; $free += [double]$v.FreeSpace }
Say 'about' 'disk_size' $size
Say 'about' 'disk_free' $free
Say 'about' 'device_id' (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SQMClient').MachineId
Say 'about' 'product_id' (Get-CimInstance Win32_OperatingSystem).SerialNumber
Say 'about' 'os64' ([Environment]::Is64BitOperatingSystem)
# Touch and pen by HID usage (digitizer page 0D: 04 touch screen, 02 pen), not
# by device name, which Windows translates.
$touch = 0; $pen = 0
foreach ($h in @(Get-CimInstance Win32_PnPEntity -Filter 'PNPClass=''HIDClass''')) {
  $ids = (@($h.CompatibleID) + @($h.HardwareID)) -join ' '
  if ($ids -match 'UP:000D_U:0004') { $touch++ }
  if ($ids -match 'UP:000D_U:0002') { $pen++ }
}
Say 'about' 'touch' $touch
Say 'about' 'pen' $pen
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""


# Linux. DMI is where the serial numbers live and it is root-only — which RTR is,
# so this reads what an unprivileged tool could not.
_LINUX = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
n=0
say() {
  # sysfs pads model strings to a fixed width, so runs of spaces are squeezed and
  # the ends trimmed — once here rather than in every line that builds a value.
  v=$(printf '%s' "$3" | tr -d '|' | tr '\n' ' ' | tr -s ' ' | sed 's/^ *//; s/ *$//')
  [ -n "$v" ] || return 0
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s\n' "$1" "$2" "$v"
}
dmi() { cat "/sys/class/dmi/id/$1" 2>/dev/null; }
# DMI holds the serials and is root-only. RTR runs as root, so this normally
# reads — but if it ever does not, an absent serial must not look like a machine
# that has none.
[ -r /sys/class/dmi/id/product_serial ] || echo '#no-dmi'
say system 'Manufacturer' "$(dmi sys_vendor)"
say system 'Model' "$(dmi product_name)"
say system 'Serial number' "$(dmi product_serial)"
say system 'UUID' "$(dmi product_uuid)"
say system 'Hostname' "$(cat /proc/sys/kernel/hostname 2>/dev/null)"
. /etc/os-release 2>/dev/null
say os 'Name' "$PRETTY_NAME"
say os 'Version' "$VERSION_ID"
say os 'Kernel' "$(uname -sr)"
say os 'Architecture' "$(uname -m)"
up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
[ -n "$up" ] && say os 'Uptime' "$((up/86400))d $(((up%86400)/3600))h $(((up%3600)/60))m"
say os 'Booted' "$(uptime -s 2>/dev/null)"
say cpu 'Model' "$(awk -F': ' '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null)"
say cpu 'Cores' "$(awk '/^processor/{n++} END{if (n) print n " logical"}' /proc/cpuinfo 2>/dev/null)"
say memory 'Total' "$(awk '/^MemTotal/{printf "%.1f GB", $2/1048576}' /proc/meminfo 2>/dev/null)"
# Per DIMM needs dmidecode, which is not always installed. The total above always
# is, so its absence costs a detail rather than the answer.
if command -v dmidecode >/dev/null 2>&1; then
  dmidecode -t memory 2>/dev/null | awk '
    /^Memory Device/ { loc=""; sz=""; sp=""; mf=""; pn=""; sn=""; inblk=1; next }
    inblk && /Locator:/ && !/Bank Locator/ { sub(/^[ \t]*Locator:[ \t]*/, ""); loc=$0 }
    inblk && /Size:/ { sub(/^[ \t]*Size:[ \t]*/, ""); sz=$0 }
    inblk && /Speed:/ && !/Configured/ { sub(/^[ \t]*Speed:[ \t]*/, ""); sp=$0 }
    inblk && /Manufacturer:/ { sub(/^[ \t]*Manufacturer:[ \t]*/, ""); mf=$0 }
    inblk && /Part Number:/ { sub(/^[ \t]*Part Number:[ \t]*/, ""); pn=$0 }
    inblk && /Serial Number:/ { sub(/^[ \t]*Serial Number:[ \t]*/, ""); sn=$0 }
    /^$/ {
      if (inblk && loc != "" && sz != "" && sz !~ /No Module/) {
        gsub(/\|/, " ", loc); gsub(/\|/, " ", pn); gsub(/\|/, " ", mf)
        print "memory|" loc "|" sz " @ " sp " " mf " " pn " SN " sn
      }
      inblk=0
    }'
fi
for d in /sys/block/*/ ; do
  b=$(basename "$d")
  case "$b" in loop*|ram*|zram*|dm-*|sr*) continue ;; esac
  sz=$(awk -v s="$(cat "$d/size" 2>/dev/null)" 'BEGIN{ if (s) printf "%.1f GB", s*512/1073741824 }')
  sn=$(cat "$d/device/serial" 2>/dev/null)
  [ -n "$sn" ] && sn="SN $sn"
  say disk "$b" "$(cat "$d/device/model" 2>/dev/null) $sz $sn"
done
say firmware 'BIOS vendor' "$(dmi bios_vendor)"
say firmware 'BIOS version' "$(dmi bios_version)"
say firmware 'BIOS date' "$(dmi bios_date)"
say firmware 'Board' "$(dmi board_vendor) $(dmi board_name)"
say firmware 'Board serial' "$(dmi board_serial)"
"""


# macOS. `system_profiler` answers most of it in one call; `sw_vers` and `sysctl`
# fill the rest.
_MAC = r"""
exec 2>/dev/null
echo '#begin'
LIMIT=__LIMIT__
n=0
say() {
  [ -n "$3" ] || return 0
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr -d '|' | tr '\n' ' ')"
}
hw=$(system_profiler SPHardwareDataType 2>/dev/null)
field() { printf '%s\n' "$hw" | awk -F': ' -v k="$1" 'index($0, k) { sub(/^[ \t]+/, "", $2); print $2; exit }'; }
say system 'Model' "$(field 'Model Name')"
say system 'Model identifier' "$(field 'Model Identifier')"
say system 'Serial number' "$(field 'Serial Number')"
say system 'Hardware UUID' "$(field 'Hardware UUID')"
say system 'Hostname' "$(hostname)"
say os 'Name' "$(sw_vers -productName 2>/dev/null) $(sw_vers -productVersion 2>/dev/null)"
say os 'Build' "$(sw_vers -buildVersion 2>/dev/null)"
say os 'Kernel' "$(uname -sr)"
say os 'Architecture' "$(uname -m)"
say cpu 'Model' "$(sysctl -n machdep.cpu.brand_string 2>/dev/null)$(field 'Chip')"
say cpu 'Cores' "$(field 'Total Number of Cores')"
say memory 'Total' "$(field 'Memory')"
say firmware 'Boot ROM' "$(field 'System Firmware Version')"
say firmware 'OS Loader' "$(field 'OS Loader Version')"
system_profiler SPStorageDataType 2>/dev/null | awk '
  /^ {4}[^ ].*:$/ { name=$0; sub(/^ */, "", name); sub(/:$/, "", name); gsub(/\|/, " ", name) }
  /Capacity:/ { sub(/^[ \t]*Capacity:[ \t]*/, ""); if (name != "") { print "disk|" name "|" $0; name="" } }'
"""


# The scripts to run on each OS, in order, as (label, body). Windows is two:
# what the machine is, then what is in it — see above.
_PASSES = {
    "win": (("system and os", "_WIN_SYSTEM"), ("hardware", "_WIN_HARDWARE")),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that read a host of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
