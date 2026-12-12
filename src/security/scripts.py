"""The scripts that ask a host how it is protected, a few per platform."""

from runscript import _scripts_for
from security.products import names


# A Windows firewall has several hundred rules, a busy one a few thousand.
MAX_ROWS_PER_HOST = 3000

# --------------------------------------------------------------------------- #
# The scripts.
#
# Each prints one record per line:
#     svc|name|running|start mode|version       a known product's service
#     wsc|name|enabled|up to date|program       a Security Center entry (Windows)
#     mp|key|value                              what Defender says of itself
#     fw|name|on|inbound|outbound|current       a firewall, or one of its profiles
#     rule|name|dir|action|on|proto|local ports|remote ports|remote addrs|program|profiles|group
#     raw|tool|where|text                       a rule as its own tool prints it
#     enc|volume|protected|state|method         a volume and its encryption
#     hard|key|value|detail                     one hardening setting
# plus `#`-prefixed metadata lines. Yes and no are 1 and 0; empty is "could not
# tell", which is a different answer from 0.
#
# A flat line format rather than JSON on purpose: RTR hands back stdout as
# loose text and truncates it, and a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character.
#
# Function names are long on purpose: PowerShell resolves an alias before a
# function, so a short one can silently be something else.
# --------------------------------------------------------------------------- #

_WIN_HEAD = r"""
Write-Output '#begin'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
function Clean($s) {
  if ($null -eq $s) { return '' }
  return (([string]$s) -replace '[\r\n\|]', ' ').Trim()
}
function Flag($b) {
  if ($null -eq $b) { return '' }
  if ($b) { return '1' }
  return '0'
}
"""

# Windows, the products. Three sources, because none is complete: the Security
# Center knows what registered with it and exists only on workstations;
# Defender answers for itself; and the services say what is installed whether
# or not it registered anywhere.
#
# A Security Center `productState` is three bytes: the middle one is 0x10 or
# 0x11 when the product is on, and the last is 0x00 when its signatures are up
# to date.
_WIN_PRODUCTS = _WIN_HEAD + r"""
try {
$want = @(__SERVICES__)
foreach ($s in @(Get-CimInstance Win32_Service)) {
  if ($want -notcontains $s.Name.ToLower()) { continue }
  $ver = ''
  if ($s.PathName -match '^"?([^"]+?\.exe)') { $ver = (Get-Item -LiteralPath $Matches[1]).VersionInfo.ProductVersion }
  Write-Output (@('svc', (Clean $s.Name), (Flag ($s.State -eq 'Running')), (Clean $s.StartMode), (Clean $ver)) -join '|')
}
$wsc = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)
if (-not $wsc.Count) { Write-Output '#wsc=none' }
foreach ($p in $wsc) {
  $st = [int]$p.productState
  $on = Flag ((($st -shr 8) -band 0x10) -ne 0)
  $fresh = Flag (($st -band 0xFF) -eq 0)
  Write-Output (@('wsc', (Clean $p.displayName), $on, $fresh, (Clean $p.pathToSignedProductExe)) -join '|')
}
$mp = Get-MpComputerStatus
if ($mp) {
  Write-Output ('mp|enabled|' + (Flag $mp.AntivirusEnabled))
  Write-Output ('mp|realtime|' + (Flag $mp.RealTimeProtectionEnabled))
  Write-Output ('mp|tamper|' + (Flag $mp.IsTamperProtected))
  Write-Output ('mp|mode|' + (Clean $mp.AMRunningMode))
  Write-Output ('mp|version|' + (Clean $mp.AMProductVersion))
  if ($mp.AntivirusSignatureLastUpdated) { Write-Output ('mp|signatures|' + $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')) }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
""".replace("__SERVICES__", ",".join("'" + n + "'" for n in names("win")))

# Windows, the firewall: the three profiles and every rule, through the
# firewall's own COM object. Get-NetFirewallRule gives the same rules and takes
# minutes over them once ports are asked for; this takes a second.
_WIN_FIREWALL = _WIN_HEAD + r"""
try {
$fw = New-Object -ComObject HNetCfg.FwPolicy2
if (-not $fw) { Write-Output '#fw=unknown' }
else {
$cur = [int]$fw.CurrentProfileTypes
foreach ($p in @(@(1, 'domain'), @(2, 'private'), @(4, 'public'))) {
  $n = $p[0]
  Write-Output (@('fw', $p[1], (Flag $fw.FirewallEnabled($n)), [int]$fw.DefaultInboundAction($n),
                  [int]$fw.DefaultOutboundAction($n), (Flag (($cur -band $n) -ne 0))) -join '|')
}
$i = 0
foreach ($r in $fw.Rules) {
  if ($i -ge __LIMIT__) { Write-Output '#truncated'; break }
  $i = $i + 1
  Write-Output (@('rule', (Clean $r.Name), [int]$r.Direction, [int]$r.Action, (Flag $r.Enabled),
                  [int]$r.Protocol, (Clean $r.LocalPorts), (Clean $r.RemotePorts),
                  (Clean $r.RemoteAddresses), (Clean $r.ApplicationName), [int]$r.Profiles,
                  (Clean $r.Grouping)) -join '|')
}
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Windows, the disks and the settings. Each setting is asked on its own and
# its own failure is its own blank: a machine without a TPM class is a machine
# without that answer, not one without any.
_WIN_HOST = _WIN_HEAD + r"""
function Hard($key, $value, $detail) { Write-Output (@('hard', $key, $value, (Clean $detail)) -join '|') }
function RegValue($path, $name) { return (Get-ItemProperty -Path $path -Name $name).$name }
try {
$vols = @(Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume)
if (-not $vols.Count) { Write-Output '#enc=unknown' }
foreach ($v in $vols) {
  if (-not $v.DriveLetter) { continue }
  Write-Output (@('enc', (Clean $v.DriveLetter), [int]$v.ProtectionStatus, [int]$v.ConversionStatus, [int]$v.EncryptionMethod) -join '|')
}
$sb = ''
try { $sb = Flag (Confirm-SecureBootUEFI -ErrorAction Stop) } catch {}
Hard 'secureboot' $sb ''
$tpm = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm
if ($tpm) { Hard 'tpm' (Flag $tpm.IsEnabled_InitialValue) (([string]$tpm.SpecVersion).Split(',')[0]) } else { Hard 'tpm' '0' '' }
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Hard 'uac' (Flag ((RegValue $sys 'EnableLUA') -eq 1)) ''
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdp = (RegValue $ts 'fDenyTSConnections') -eq 0
Hard 'rdp' (Flag $rdp) ''
if ($rdp) { Hard 'rdp_nla' (Flag ((RegValue ($ts + '\WinStations\RDP-Tcp') 'UserAuthentication') -eq 1)) '' }
$smb = Get-SmbServerConfiguration
if ($smb) { Hard 'smb1' (Flag $smb.EnableSMB1Protocol) '' } else { Hard 'smb1' '' '' }
$ppl = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
Hard 'lsa' (Flag ($ppl -eq 1 -or $ppl -eq 2)) ''
$dg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
if ($dg) { Hard 'credguard' (Flag (@($dg.SecurityServicesRunning) -contains 1)) '' } else { Hard 'credguard' '' '' }
$wd = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
Hard 'wdigest' (Flag ($wd -eq 1)) ''
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux, the products, the disks and the settings. Nothing registers a
# protection product here, so the known ones are looked for by unit and by
# process. A disk counts as encrypted when a dm-crypt device is among what its
# filesystem sits on, however many layers down. Swap in memory (zram) is
# neither: it never reaches a disk, and is said to be that.
_LINUX_HOST = r"""
echo '#begin'
exec 2>/dev/null
export LC_ALL=C
U=$(systemctl list-units --type=service --all --no-legend --plain | awk '{print $1 "|" $3}')
P=$(ps -eo comm= | sort -u)
for n in __NAMES__; do
  a=$(printf '%s\n' "$U" | awk -F'|' -v n="$n.service" '$1==n{print $2; exit}')
  if [ -n "$a" ]; then
    r=0; [ "$a" = active ] && r=1
    echo "svc|$n|$r||"
  elif printf '%s\n' "$P" | grep -qxF "$n"; then
    echo "svc|$n|1||"
  fi
done
for m in / /home; do
  src=$(findmnt -no SOURCE "$m" | sed 's/\[.*//')
  [ -n "$src" ] || continue
  if lsblk -rsno TYPE "$src" | grep -qx crypt; then echo "enc|$m|1||LUKS"; else echo "enc|$m|0||"; fi
done
sw=$(swapon --noheadings --show=NAME | head -n 1)
if [ -n "$sw" ]; then
  if lsblk -rsno TYPE "$sw" | grep -qx crypt; then echo "enc|swap|1||LUKS"
  elif [ "${sw#/dev/zram}" != "$sw" ]; then echo "enc|swap|||zram"
  else echo "enc|swap|0||"; fi
fi
if command -v getenforce >/dev/null; then echo "hard|selinux|$(getenforce)|"
elif [ "$(cat /sys/module/apparmor/parameters/enabled)" = Y ]; then echo 'hard|apparmor|1|'
else echo 'hard|mac|0|'; fi
sb=''
f=$(ls /sys/firmware/efi/efivars/SecureBoot-* | head -n 1)
[ -d /sys/firmware/efi ] && sb=0
[ -n "$f" ] && sb=$(od -An -t u1 "$f" | awk '{v=$NF} END{print v}')
echo "hard|secureboot|$sb|"
ssh=0
for u in sshd ssh; do systemctl is-active -q "$u" && ssh=1; done
echo "hard|ssh|$ssh|"
if [ "$ssh" = 1 ]; then
  c=$(sshd -T)
  echo "hard|ssh_root|$(printf '%s\n' "$c" | awk '$1=="permitrootlogin"{print $2}')|"
  echo "hard|ssh_password|$(printf '%s\n' "$c" | awk '$1=="passwordauthentication"{print $2}')|"
fi
""".replace("__NAMES__", " ".join(names("linux")))

# Linux, the firewall. Whichever front end is in charge answers, with its rules
# as it prints them: ufw or firewalld where one is on, else the kernel's own
# tables. Under ufw or firewalld the kernel tables are theirs, generated and
# hundreds of lines long, so they are not listed a second time.
_LINUX_FIREWALL = r"""
echo '#begin'
exec 2>/dev/null
export LC_ALL=C
LIMIT=__LIMIT__
front=0
if command -v ufw >/dev/null; then
  if ufw status | grep -q '^Status: active'; then
    front=1
    echo "fw|ufw|1|$(ufw status verbose | sed -n 's/^Default: //p')||"
    ufw status | awk 'f && NF {print "raw|ufw||" $0} /^--/ {f=1}' | head -n "$LIMIT"
  else echo 'fw|ufw|0|||'; fi
fi
if command -v firewall-cmd >/dev/null; then
  if systemctl is-active -q firewalld; then
    front=1
    echo "fw|firewalld|1|$(firewall-cmd --get-default-zone)||"
    for z in $(firewall-cmd --get-active-zones | grep -v '^ '); do
      firewall-cmd --zone="$z" --list-all | sed 1d | awk -v z="$z" 'NF && $2 != "" {sub(/^[ \t]+/, ""); gsub(/\|/, " "); print "raw|firewalld|" z "|" $0}'
    done | head -n "$LIMIT"
  else echo 'fw|firewalld|0|||'; fi
fi
if [ "$front" = 0 ]; then
  R=$(nft list ruleset)
  if [ -n "$R" ]; then
    echo 'fw|nftables|1|||'
    printf '%s\n' "$R" | awk '/^table/ {t=$2 " " $3} /^\tchain/ {c=$2} /^\t\t/ {sub(/^\t+/, ""); gsub(/\|/, " "); print "raw|nftables|" t " " c "|" $0}' | head -n "$LIMIT"
  else
    I=$(iptables -S)
    if printf '%s\n' "$I" | grep -q -e '^-A' -e '^-P [A-Z]* DROP'; then
      echo 'fw|iptables|1|||'
      printf '%s\n' "$I" | awk '{gsub(/\|/, " "); print "raw|iptables||" $0}' | head -n "$LIMIT"
    else echo '#fw=none'; fi
  fi
fi
"""

# macOS, in one script: the known products by process, the application
# firewall and pf, FileVault, and the settings Apple calls security.
_MAC = r"""
echo '#begin'
exec 2>/dev/null
export LC_ALL=C
P=$(ps -axo comm= | sed 's|.*/||' | tr 'A-Z' 'a-z' | sort -u)
for n in __NAMES__; do
  printf '%s\n' "$P" | grep -qxF "$n" && echo "svc|$n|1||"
done
F=/usr/libexec/ApplicationFirewall/socketfilterfw
on=0; $F --getglobalstate | grep -qi enabled && on=1
st=''; $F --getstealthmode | grep -qi 'is on' && st=stealth
echo "fw|application firewall|$on|$st||"
$F --listapps | awk 'NF {gsub(/\|/, " "); print "raw|application firewall||" $0}' | head -n __LIMIT__
pf=0; pfctl -s info | grep -q 'Status: Enabled' && pf=1
echo "fw|pf|$pf|||"
[ "$pf" = 1 ] && pfctl -sr | awk 'NF {gsub(/\|/, " "); print "raw|pf||" $0}' | head -n __LIMIT__
fv=0; fdesetup status | grep -q 'FileVault is On' && fv=1
echo "enc|/|$fv||FileVault"
s=''; csrutil status | grep -q enabled && s=1; csrutil status | grep -q disabled && s=0
echo "hard|sip|$s|"
g=''; spctl --status | grep -q enabled && g=1; spctl --status | grep -q disabled && g=0
echo "hard|gatekeeper|$g|"
r=0; launchctl print-disabled system | grep -q '"com.openssh.sshd" => enabled' && r=1
echo "hard|ssh|$r|"
""".replace("__NAMES__", " ".join(names("mac")))


# The scripts to run on each OS, in order, as (label, body). Split so that one
# that trips still leaves the others' answers; each says `#begin` first.
_PASSES = {
    "win": (("products", "_WIN_PRODUCTS"), ("firewall", "_WIN_FIREWALL"), ("host", "_WIN_HOST")),
    "linux": (("host", "_LINUX_HOST"), ("firewall", "_LINUX_FIREWALL")),
    "mac": (("all", "_MAC"),),
}


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The scripts that ask a Falcon `platform_name` how it is protected."""
    return _scripts_for(platform, _PASSES, globals(), limit)
