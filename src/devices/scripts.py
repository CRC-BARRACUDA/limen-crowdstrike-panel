"""The scripts that list the devices attached to a host, now and before, one per platform."""

from runscript import _scripts_for


# A machine that has been in use for years has seen a few hundred devices; the
# cap is a guard, and when it bites the section says so.
MAX_ROWS_PER_HOST = 400

# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one device per line as
#     category|type|id|vendor|product|serial|connected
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

# Windows: the same two sources the local `devices` module uses. The registry
# `Enum` tree is the history — a key per device ever attached, with no notion of
# what is here now — and `Get-PnpDevice -PresentOnly` is the live view. Matched
# by device instance id.
#
# If presence cannot be resolved at all, that is reported (`#present=unknown`)
# rather than silently leaving every row disconnected: "nothing is plugged in"
# is a much stronger claim than "we could not tell", and the wrong one.
_WIN = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
function Clean($s) {
  if (-not $s) { return '' }
  $t = [string]$s
  if ($t.StartsWith('@')) {
    $i = $t.IndexOf(';')
    if ($i -ge 0) { $t = $t.Substring($i + 1) } else { $t = '' }
  }
  return ($t -replace '[\r\n\|]', ' ').Trim()
}
$present = @{}
foreach ($p in @(Get-PnpDevice -PresentOnly)) {
  if ($p.InstanceId) { $present[([string]$p.InstanceId).ToUpper()] = 1 }
}
if ($present.Count -eq 0) {
  foreach ($p in @(Get-WmiObject Win32_PnPEntity)) {
    if ($p.DeviceID) { $present[([string]$p.DeviceID).ToUpper()] = 1 }
  }
}
if ($present.Count -eq 0) { Write-Output '#present=unknown' } else { Write-Output '#present=ok' }
try {
$sources = @(
  @('USB','usb','usb'),
  @('USBSTOR','usb','flash'),
  @('PCI','pci','pci'),
  @('DISPLAY','monitor','display'),
  @('SCSI','disk','disk'),
  @('IDE','disk','disk'),
  @('BTHENUM','bluetooth','device')
)
$n = 0
foreach ($s in $sources) {
  $root = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $s[0]
  if (-not (Test-Path $root)) { continue }
  foreach ($g in @(Get-ChildItem $root)) {
    foreach ($i in @(Get-ChildItem $g.PSPath)) {
      if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
      $n = $n + 1
      $prop = Get-ItemProperty $i.PSPath
      $name = Clean $prop.FriendlyName
      if (-not $name) { $name = Clean $prop.DeviceDesc }
      $inst = $s[0] + '\' + $g.PSChildName + '\' + $i.PSChildName
      $c = '0'
      if ($present.ContainsKey($inst.ToUpper())) { $c = '1' }
      $fields = @($s[1], $s[2], (Clean $g.PSChildName), (Clean $prop.Mfg), $name, (Clean $i.PSChildName), $c)
      Write-Output ($fields -join '|')
    }
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux: `/sys` is the live view across buses, and the kernel journal is the only
# history there is — so what "ever connected" means here is bounded by journal
# retention, not by the machine's lifetime. Said out loud in the note, because a
# short retention makes a clean-looking result that has not actually looked far.
#
# History rows are emitted with connected=0 and keyed the same way the local
# module keys them (vid:pid:serial); merging them with the live rows happens on
# our side, so a device that is both in the journal and attached now ends up as
# one row that is connected.
_LINUX = r"""
echo '#begin'
# Nothing reaches this machine's screen: stderr goes nowhere for the whole
# script, so a missing tool or an unreadable sysfs node is silence rather than a
# line in somebody's terminal. What Limen needs to know travels on stdout, which
# only RTR reads.
exec 2>/dev/null
LIMIT=__LIMIT__
n=0
clean() { printf '%s' "$1" | tr -d '|' | tr -d '\r\n' ; }
emit() {
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$(clean "$3")" "$(clean "$4")" "$(clean "$5")" "$(clean "$6")" "$7"
}
echo '#present=ok'

# USB attached now.
for d in /sys/bus/usb/devices/*/ ; do
  [ -r "$d/idVendor" ] || continue
  emit usb usb "$(cat "$d/idVendor" 2>/dev/null):$(cat "$d/idProduct" 2>/dev/null)" \
       "$(cat "$d/manufacturer" 2>/dev/null)" "$(cat "$d/product" 2>/dev/null)" \
       "$(cat "$d/serial" 2>/dev/null)" 1
done

# PCI. lspci resolves the numeric ids to names; without it the raw ids are still
# an identity, just not a readable one.
if command -v lspci >/dev/null 2>&1; then
  lspci -mm 2>/dev/null | awk -F'"' '{ printf "pci|pci|%s|%s|%s||1\n", $1, $4, $6 }' \
    | sed 's/  *|/|/' | head -n 300
else
  for d in /sys/bus/pci/devices/*/ ; do
    [ -r "$d/vendor" ] || continue
    emit pci pci "$(basename "$d")" "$(cat "$d/vendor" 2>/dev/null)" "$(cat "$d/device" 2>/dev/null)" "" 1
  done
fi

# Disks (skipping the virtual ones: loop, ram, device-mapper).
for d in /sys/block/*/ ; do
  b=$(basename "$d")
  case "$b" in loop*|ram*|zram*|dm-*|sr*) continue ;; esac
  emit disk disk "$b" "$(cat "$d/device/vendor" 2>/dev/null)" \
       "$(cat "$d/device/model" 2>/dev/null)" "$(cat "$d/device/serial" 2>/dev/null)" 1
done

# Network interfaces.
for d in /sys/class/net/*/ ; do
  b=$(basename "$d")
  [ "$b" = "lo" ] && continue
  emit net nic "$b" "" "" "$(cat "$d/address" 2>/dev/null)" 1
done

# USB history from the kernel journal. The kernel logs the ids on one line and
# the strings on later ones, all tagged with the same bus address, so the lines
# are joined on that address.
if command -v journalctl >/dev/null 2>&1; then
  journalctl -k --no-pager -o cat 2>/dev/null | awk '
    function key(s) { sub(/.*usb /, "", s); sub(/:.*/, "", s); return s }
    /usb [0-9]+-[0-9.]+: New USB device found/ {
      d = key($0); v = ""; p = ""
      if (match($0, /idVendor=[0-9a-fA-F]+/)) v = substr($0, RSTART+9,  RLENGTH-9)
      if (match($0, /idProduct=[0-9a-fA-F]+/)) p = substr($0, RSTART+10, RLENGTH-10)
      V[d] = v; P[d] = p
    }
    /usb [0-9]+-[0-9.]+: Product: / { d = key($0); s = $0; sub(/.*Product: /, "", s); R[d] = s }
    /usb [0-9]+-[0-9.]+: Manufacturer: / { d = key($0); s = $0; sub(/.*Manufacturer: /, "", s); M[d] = s }
    /usb [0-9]+-[0-9.]+: SerialNumber: / { d = key($0); s = $0; sub(/.*SerialNumber: /, "", s); S[d] = s }
    END {
      for (d in V) {
        k = V[d] ":" P[d] "|" M[d] "|" R[d] "|" S[d]
        if (!(k in seen)) { seen[k] = 1; print "usb|usb|" k "|0" }
      }
    }
  ' | head -n 300
fi
"""

# macOS: `system_profiler` reports what is attached, and nothing reports what
# used to be — so this returns the present state and says as much
# (`#history=none`), rather than letting an empty history read as a clean machine.
_MAC = r"""
echo '#begin'
exec 2>/dev/null
echo '#present=ok'
echo '#history=none'
system_profiler SPUSBDataType 2>/dev/null | awk '
  /^ *[^ ].*:$/ { name = $0; sub(/^ */, "", name); sub(/:$/, "", name) }
  /Product ID:/   { p = $3 }
  /Vendor ID:/    { v = $3; ven = ""; if (match($0, /\(.*\)/)) ven = substr($0, RSTART+1, RLENGTH-2) }
  /Serial Number:/ { s = $3
    gsub(/\|/, " ", name); gsub(/\|/, " ", ven)
    print "usb|usb|" v ":" p "|" ven "|" name "|" s "|1"
    s = "" }
' | head -n 300
system_profiler SPStorageDataType 2>/dev/null | awk '
  /^ *[^ ].*:$/ { name = $0; sub(/^ */, "", name); sub(/:$/, "", name); gsub(/\|/, " ", name) }
  /Physical Drive:/ { print "disk|disk|" name "|||" "|1" }
' | head -n 100
"""


# The scripts to run on each OS, in order, as (label, body). Each says `#begin`
# first: the runner takes that as proof the script ran at all.
_PASSES = {
    "win": (("all", "_WIN"),),
    "linux": (("all", "_LINUX"),),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that list the devices of a Falcon `platform_name`."""
    return _scripts_for(platform, _PASSES, globals(), limit)
