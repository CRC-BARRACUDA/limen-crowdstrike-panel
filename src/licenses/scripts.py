"""The script that asks a Windows host how Windows and Office are licensed."""

from runscript import _scripts_for


# A machine has a handful of licences; the cap is a guard against a store that
# lists every edition there is.
MAX_ROWS_PER_HOST = 200

# --------------------------------------------------------------------------- #
# The query.
#
# Prints one record per line as
#     lic|kind|name|status|channel|key|expires|kms|description
#     fact|section|item|value
# plus `#`-prefixed metadata lines. A flat line format rather than JSON on
# purpose: RTR hands back stdout as loose text and truncates it, and a truncated
# JSON document is worth nothing while a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character — one in here corrupts the
# command on the wire, so nothing is escaped and everything is single-quoted.
# --------------------------------------------------------------------------- #
_WIN = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
Write-Output '#begin'
$n = 0
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
function Fact($section, $item, $value) {
  $v = Clean $value
  if ($v) { Write-Output ('fact|' + $section + '|' + (Clean $item) + '|' + $v) }
}
# Builds a line, or $null for something that is not a licence on this machine. It
# must not write anything itself: in PowerShell a function's output stream IS its
# return value, so a Write-Output in here would be swallowed by the caller's
# if-condition rather than reaching stdout.
function Line($kind, $p) {
  # Only products with a key installed are licences on this machine; the class
  # also lists every edition Windows COULD be, which is not an answer.
  if (-not $p.PartialProductKey) { return $null }
  $expires = ''
  if ($p.GracePeriodRemaining -and $p.GracePeriodRemaining -gt 0) {
    $expires = [string][int]($p.GracePeriodRemaining / 1440) + ' days'
  }
  $kms = ''
  if ($p.KeyManagementServiceMachine) {
    $kms = (Clean $p.KeyManagementServiceMachine)
    if ($p.KeyManagementServicePort) { $kms = $kms + ':' + (Clean $p.KeyManagementServicePort) }
  } elseif ($p.DiscoveredKeyManagementServiceMachineName) {
    $kms = (Clean $p.DiscoveredKeyManagementServiceMachineName) + ' (discovered)'
  }
  return (@('lic', $kind, (Clean $p.Name), (Clean $p.LicenseStatus),
            (Clean $p.ProductKeyChannel), (Clean $p.PartialProductKey),
            $expires, $kms, (Clean $p.Description)) -join '|')
}
try {
foreach ($p in @(Get-CimInstance SoftwareLicensingProduct)) {
  if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $app = ([string]$p.ApplicationID).ToLower()
  $kind = 'other'
  if ($app -eq '55c92734-d682-4d71-983e-d6ec3f16059f') { $kind = 'windows' }
  elseif ($app -eq '0ff1ce15-a989-479d-af46-f275c6370663') { $kind = 'office' }
  $line = Line $kind $p
  if ($line) { Write-Output $line; $n = $n + 1 }
}
# Office 2010-2013 predates the shared class and keeps its own. On a machine that
# never had it, the class does not exist and this is silence.
foreach ($p in @(Get-CimInstance OfficeSoftwareProtectionProduct)) {
  if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
  $line = Line 'office' $p
  if ($line) { Write-Output $line; $n = $n + 1 }
}

$svc = Get-CimInstance SoftwareLicensingService
Fact 'windows' 'Client machine id' $svc.ClientMachineID
Fact 'windows' 'KMS host configured' $svc.KeyManagementServiceMachine
Fact 'windows' 'Windows edition' (Get-CimInstance Win32_OperatingSystem).Caption
# RTR runs as SYSTEM, so the OEM key held in firmware — which needs administrator
# and is often unreadable to the local module — usually is readable here. Its
# absence is still reported rather than left as a blank that reads like 'no key'.
$oem = Clean $svc.OA3xOriginalProductKey
if ($oem) { Fact 'windows' 'OEM key in firmware' $oem } else { Write-Output '#no-oem' }

# Click-to-Run Office has no product key to speak of; the channel and build are
# what identify a subscription install. Machine-wide, so SYSTEM reads it.
$c2r = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
if (Test-Path $c2r) {
  $cfg = Get-ItemProperty $c2r
  Fact 'office' 'Click-to-Run products' $cfg.ProductReleaseIds
  Fact 'office' 'Version' $cfg.VersionToReport
  Fact 'office' 'Update channel' $cfg.UpdateChannel
  Fact 'office' 'Platform' $cfg.Platform
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""


# Windows only: the licensing store this reads exists on no other platform.
_PASSES = {"win": (("all", "_WIN"),)}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The query, ready to send. For a Windows host: the caller has checked."""
    return _scripts_for(platform, _PASSES, globals(), limit)
