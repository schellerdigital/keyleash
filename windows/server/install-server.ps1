# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  keyleash-Server (Ticket-Server, CA, Signaturdienst) auf einem Windows Server einrichten, z. B. dc1.
  Set up the keyleash server (ticket server, CA, signing service) on Windows Server.

.DESCRIPTION
  Als Administrator, im entpackten Quellstand (keyleash-lab) ausführen. Mehrfach ausführbar.
    C:\Program Files\keyleash-server   Programm (lib, server, tools, deploy)
    C:\ProgramData\keyleash-server     keyleash.env, tls\, state\ (Schlüssel!), venv\, server.log
                                       nur SYSTEM und Administratoren
  Dienst: geplante Aufgabe "keyleash-server" beim Systemstart als SYSTEM, Neustart bei Absturz.
  Firewall: TCP 8743 nur aus -Allow (Domänenprofil).

  Voraussetzung: Python 3.10 oder neuer (python.org, "for all users"; oder winget install Python.Python.3.12).
  Das Paket "cryptography" liegt für Python 3.10–3.15 bei (windows\server\wheelhouse, ohne Internet);
  sonst lädt pip es aus dem Internet oder aus -Wheelhouse.

  Unterschiede zu Linux: Der Signaturdienst läuft im Serverprozess (keine getrennte Rolle über Unix-Socket);
  syslog nur mit KEYLEASH_SYSLOG_ADDR=HOST:PORT; Hook-Skripte (.sh) laufen nicht.

.EXAMPLE
  .\windows\server\install-server.ps1 -Allow 172.16.2.0/24
.EXAMPLE
  .\windows\server\install-server.ps1 -Uninstall      # Aufgabe und Firewallregel entfernen, Daten bleiben
#>
[CmdletBinding()]
param(
  [string]$Name = ("$env:COMPUTERNAME.$env:USERDNSDOMAIN").ToLower().TrimEnd('.'),
  [string]$Listen = "0.0.0.0:8743",
  [string]$Allow = "",
  [string]$Python = "",
  [string]$Wheelhouse = "",
  [ValidateSet("de", "en")][string]$Lang = "de",
  [string]$Source = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
function T($de, $en) { if ($Lang -eq "en") { $en } else { $de } }
function Ok($m) { Write-Host "  ✔ $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  ! $m" -ForegroundColor Yellow }
function Step($m) { Write-Host "`n▶ $m" -ForegroundColor Cyan }
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }
# Externe Programme: Meldungen auf stderr (pip, python) dürfen das Skript nicht abbrechen (Windows PowerShell 5.1
# macht daraus sonst bei ErrorActionPreference=Stop einen Abbruch). Ergebnis über $LASTEXITCODE.
function Native([scriptblock]$sb) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try { & $sb } finally { $ErrorActionPreference = $old }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die (T "als Administrator ausführen" "run as administrator")
}
$Prog = Join-Path $env:ProgramFiles "keyleash-server"
$Data = Join-Path $env:ProgramData "keyleash-server"
$Task = "keyleash-server"
$Port = [int]($Listen.Split(":")[-1])

if ($Uninstall) {
  Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName "keyleash-server*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Ok (T "Aufgabe und Firewallregel entfernt; Daten in $Data bleiben (Schlüssel!)" "task and firewall rule removed; data in $Data kept (keys!)")
  exit 0
}
if (-not $Allow) { Die (T "-Allow angeben, z. B. 172.16.2.0/24 (wer den Server erreichen darf)" "pass -Allow, e.g. 172.16.2.0/24") }

if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  Warn (T "Dies ist ein Domänencontroller. Im Lab in Ordnung; im Betrieb gehört der keyleash-Server auf ein eigenes, gehärtetes System der Ebene 0 (Tier 0)." `
          "This is a domain controller. Fine in a lab; in production run the keyleash server on its own hardened tier-0 system.")
}

# ------------------------------------------------------------ Python ---
Step "Python"
$cands = @()
if ($Python) { $cands += $Python }
$cands += @("py", "python")
$py = $null
foreach ($c in $cands) {
  try {
    $exe = if ($c -eq "py") { Native { & py -3 -c "import sys;print(sys.executable)" 2>$null } } else { Native { & $c -c "import sys;print(sys.executable)" 2>$null } }
    if ($LASTEXITCODE -eq 0 -and $exe -and (Test-Path $exe) -and $exe -notmatch "WindowsApps") { $py = $exe.Trim(); break }
  } catch { }
}
if (-not $py) { Die (T "Python 3.10+ nicht gefunden (python.org, für alle Benutzer installieren, oder -Python PFAD)" "Python 3.10+ not found (python.org, install for all users, or -Python PATH)") }
$ver = & $py -c "import sys;print('%d.%d' % sys.version_info[:2])"
if ([version]$ver -lt [version]"3.10") { Die "Python $ver < 3.10" }
Ok "$py ($ver)"
if ($py -match '\\AppData\\') {
  Warn (T "Python ist nur für diesen Benutzer installiert. Läuft im Lab (SYSTEM darf das Profil lesen), bricht aber, wenn Python dort aktualisiert oder entfernt wird. Besser: für alle Benutzer installieren." `
          "Python is installed for this user only. Works in a lab, but breaks if it is updated or removed there. Better: install for all users.")
}

# ------------------------------------------------------------ Programm und Daten ---
Step (T "Programm und Daten" "Program and data")
foreach ($d in "lib", "server", "tools", "deploy") {
  if (-not (Test-Path (Join-Path $Source $d))) { Die ((T "Quellstand unvollständig: " "source tree incomplete: ") + (Join-Path $Source $d)) }
}
New-Item -ItemType Directory -Force $Prog, $Data, "$Data\tls", "$Data\state" | Out-Null
foreach ($d in "lib", "server", "tools", "deploy") {
  robocopy (Join-Path $Source $d) (Join-Path $Prog $d) /MIR /NFL /NDL /NJH /NJS /NP /XD __pycache__ | Out-Null
  if ($LASTEXITCODE -ge 8) { Die "robocopy $d ($LASTEXITCODE)" }
}
# Daten (Schlüssel der CA und des Ticket-Servers!) nur für SYSTEM und Administratoren
icacls $Data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Ok "$Prog, $Data"

Step (T "Python-Umgebung (cryptography)" "Python environment (cryptography)")
$venv = Join-Path $Data "venv"
if (-not (Test-Path "$venv\Scripts\python.exe")) { Native { & $py -m venv $venv }; if ($LASTEXITCODE -ne 0) { Die "venv" } }
$vpy = "$venv\Scripts\python.exe"
$base = @("-m", "pip", "install", "--disable-pip-version-check", "-q", "cryptography")
$bundled = Join-Path $PSScriptRoot "wheelhouse"
$installed = $false
foreach ($wh in @($Wheelhouse, $(if (Test-Path $bundled) { $bundled }))) {
  if (-not $wh) { continue }
  Native { & $vpy @base --no-index --find-links $wh 2>&1 | Out-Null }
  if ($LASTEXITCODE -eq 0) { $installed = $true; Ok ((T "aus " "from ") + $wh); break }
}
if (-not $installed) {
  Write-Host ("  · " + (T "kein passendes beigelegtes Paket, lade aus dem Internet …" "no matching bundled package, downloading …"))
  Native { & $vpy @base }
  if ($LASTEXITCODE -ne 0) { Die (T "pip install cryptography fehlgeschlagen (kein passendes Wheel, kein Internet? -Wheelhouse)" "pip install cryptography failed (no matching wheel, no internet? -Wheelhouse)") }
}
Ok ("cryptography " + (& $vpy -c "import cryptography;print(cryptography.__version__)"))

# ------------------------------------------------------------ TLS ---
Step "TLS"
$ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | ForEach-Object IPAddress)
$tlsArgs = @("$Prog\tools\tls-selfsigned.py", "--name", $Name, "--name", $env:COMPUTERNAME.ToLower(), "--out", "$Data\tls")
foreach ($ip in $ips) { $tlsArgs += @("--ip", $ip) }
$fp = Native { & $vpy @tlsArgs }
if ($LASTEXITCODE -ne 0) { Die "TLS" }
Ok "$Data\tls\server.pem  ($fp)"

# ------------------------------------------------------------ Einstellungen ---
Step (T "Einstellungen" "Settings")
$envFile = Join-Path $Data "keyleash.env"
$fwd = { param($p) $p -replace '\\', '/' }      # Pfade mit / (die Datei wird wie eine Shell-Zeile gelesen)
if (-not (Test-Path $envFile)) {
  $buf = New-Object byte[] 24
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
  $token = -join ($buf | ForEach-Object { $_.ToString("x2") })
  $content = @"
# keyleash-Server unter Windows (windows/server/install-server.ps1). Nach Änderungen: Aufgabe "$Task" neu starten
KEYLEASH_LANG=$Lang
KEYLEASH_STATE=$(& $fwd "$Data\state")
KEYLEASH_LISTEN=$Listen
KEYLEASH_TLS_CERT=$(& $fwd "$Data\tls\server.pem")
KEYLEASH_TLS_KEY=$(& $fwd "$Data\tls\server-key.pem")
KEYLEASH_ALLOWED_CIDRS=$Allow,127.0.0.1/32
# Aufnahme: gemeinsames Token UND Freigabe je Maschine (keyleash-admin enroll-approve)
KEYLEASH_ENROLL_TOKEN=$token
KEYLEASH_ENROLL_APPROVAL=1
# SIEM: Ereignisse in state/server/siem.jsonl; zusätzlich an syslog nur per UDP:
#KEYLEASH_SYSLOG=1
#KEYLEASH_SYSLOG_ADDR=SIEM-HOST:514
KEYLEASH_AUTO_REVOKE=1
KEYLEASH_AUTO_REVOKE_COUNT=3
KEYLEASH_AUTO_REVOKE_WINDOW=300
# Menge/Missbrauch (Opt-in): wiederholtes Überschreiten der weichen Grenze sperrt hart; Rücknahme per unrevoke
#KEYLEASH_AUTO_REVOKE_ABUSE=1
KEYLEASH_TTL=600
KEYLEASH_SHORTCERT_MAX=600
# Always Encrypted auf Rechnern ohne TPM: Öffnen eines Spaltenschlüssels je System und Stunde
KEYLEASH_REMOTE_DECRYPT_LIMIT=120
# Code-Prüfung (Wächter, keyleash-admin code-register): Bericht höchstens so alt; 1 = bei Änderung sperren
KEYLEASH_CODE_MAX_AGE=60
#KEYLEASH_CODE_STRICT=1
# SIEM-Ereignisse zusätzlich ins Windows-Ereignisprotokoll "keyleash" (Standard an; 0 = aus)
#KEYLEASH_EVENTLOG=0
#KEYLEASH_MK_FARMS=$(& $fwd "$Data\mk-farms.json")
#KEYLEASH_SIEM_PUB=$(& $fwd "$Data\siem_pub.pem")
#KEYLEASH_SIEM_MAP=$(& $fwd "$Data\siem-map.json")
KEYLEASH_APPROVAL=
# NetHSM (empfohlen): "$Prog\tools\nethsm-setup.py" pin/import, dann:
#KEYLEASH_KEYSTORE=nethsm
#KEYLEASH_NETHSM_URL=https://NETHSM:8443
#KEYLEASH_NETHSM_CA=$(& $fwd "$Data\nethsm-ca.pem")
#KEYLEASH_NETHSM_PASS_FILE=$(& $fwd "$Data\nethsm-operator.pass")
"@
  [IO.File]::WriteAllText($envFile, $content, (New-Object Text.UTF8Encoding $false))   # ohne BOM
  Ok ((T "angelegt (Aufnahme-Token zufällig): " "created (random enrolment token): ") + $envFile)
} else { Ok ((T "vorhanden, unverändert: " "present, unchanged: ") + $envFile) }

# Startdatei und Werkzeuge
$common = "@echo off`r`nset KEYLEASH_ENV=$envFile`r`nset PYTHONUTF8=1`r`n"
Set-Content -Encoding ASCII "$Data\run-server.cmd" ($common + "`"$vpy`" `"$Prog\server\authz_server.py`" >> `"$Data\server.log`" 2>&1`r`n")
Set-Content -Encoding ASCII "$Prog\keyleash-admin.cmd" ($common + "`"$vpy`" `"$Prog\deploy\keyleash-admin.py`" %*`r`n")
Set-Content -Encoding ASCII "$Prog\keyleash-remote-setup.cmd" ($common + "`"$vpy`" `"$Prog\tools\remote-setup.py`" %*`r`n")
Set-Content -Encoding ASCII "$Prog\keyleash-siem-revoke.cmd" ($common + "`"$vpy`" `"$Prog\tools\siem-revoke.py`" %*`r`n")
Set-Content -Encoding ASCII "$Prog\keyleash-nethsm-setup.cmd" ($common + "`"$vpy`" `"$Prog\tools\nethsm-setup.py`" %*`r`n")
Ok "keyleash-admin.cmd, keyleash-remote-setup.cmd, keyleash-siem-revoke.cmd, keyleash-nethsm-setup.cmd ($Prog)"

# ------------------------------------------------------------ Ereignisprotokoll ---
# Windows-Ereignisprotokoll "keyleash" (Anwendungs- und Dienstprotokolle\keyleash) mit eigener Quelle
function Register-KeyleashEventSource([string]$Source) {
  $log = "keyleash"
  try {
    if ([Diagnostics.EventLog]::SourceExists($Source) -and [Diagnostics.EventLog]::LogNameFromSourceName($Source, ".") -ne $log) {
      [Diagnostics.EventLog]::DeleteEventSource($Source)              # alte Zuordnung, z. B. "Application"
    }
    # .NET statt New-EventLog/Limit-EventLog: geht in Windows PowerShell 5.1 und in PowerShell 7
    if (-not [Diagnostics.EventLog]::SourceExists($Source)) {
      [Diagnostics.EventLog]::CreateEventSource((New-Object Diagnostics.EventSourceCreationData($Source, $log)))
    }
    $el = New-Object Diagnostics.EventLog($log)
    $el.MaximumKilobytes = 20480
    $el.ModifyOverflowPolicy([Diagnostics.OverflowAction]::OverwriteAsNeeded, 0)
    $el.Dispose()
    # Meldungstext "%1" für beliebige Ereignis-IDs (sonst zeigt die Ereignisanzeige "Beschreibung nicht gefunden")
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$log\$Source"
    $dll = Join-Path $env:SystemRoot "Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll"
    if ((Test-Path $dll) -and -not (Get-ItemProperty $k -Name EventMessageFile -ErrorAction SilentlyContinue)) {
      New-ItemProperty $k -Name EventMessageFile -PropertyType ExpandString -Value $dll -Force | Out-Null
    }
    [Diagnostics.EventLog]::WriteEntry($Source, (T "keyleash: Quelle $Source eingerichtet" "keyleash: source $Source registered"),
                                       [Diagnostics.EventLogEntryType]::Information, 1)
    return $true
  } catch { Write-Host ("  ! " + (T "Ereignisprotokoll nicht eingerichtet: " "event log not set up: ") + $_.Exception.Message) -ForegroundColor Yellow; return $false }
}
Step (T "Windows-Ereignisprotokoll" "Windows event log")
if (Register-KeyleashEventSource "keyleash-server") {
  Ok (T "SIEM-Ereignisse zusätzlich in Ereignisanzeige → Anwendungs- und Dienstprotokolle → keyleash (Quelle keyleash-server)" `
        "SIEM events also go to Event Viewer → Applications and Services Logs → keyleash (source keyleash-server)")
}

# ------------------------------------------------------------ Dienst ---
Step (T "Dienst (geplante Aufgabe)" "Service (scheduled task)")
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$Data\run-server.cmd`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
Start-Sleep 1
Start-ScheduledTask -TaskName $Task
Ok (T "gestartet; Protokoll: $Data\server.log" "started; log: $Data\server.log")

Step "Firewall"
Get-NetFirewallRule -DisplayName "keyleash-server*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "keyleash-server (TCP $Port)" -Direction Inbound -Protocol TCP -LocalPort $Port `
  -RemoteAddress ($Allow -split ",") -Profile Domain,Private -Action Allow | Out-Null
Ok "TCP $Port ← $Allow"

Step (T "Prüfen" "Check")
$ok = $false
foreach ($i in 1..20) {
  Start-Sleep 1
  Native { & $vpy -c "import ssl,urllib.request,sys; c=ssl.create_default_context(cafile=sys.argv[1]); urllib.request.urlopen('https://127.0.0.1:$Port/authz', context=c, timeout=3)" "$Data\tls\server.pem" 2>$null }
  if ($LASTEXITCODE -eq 0) { $ok = $true; break }
}
if ($ok) { Ok "https://${Name}:$Port/authz" } else { Warn ((T "Server antwortet noch nicht – Protokoll: " "server not answering yet – log: ") + "$Data\server.log") }

Write-Host ""
Write-Host (T "Für Clients:" "For clients:")
Write-Host "  KEYLEASH_SERVER=https://${Name}:$Port"
Write-Host "  KEYLEASH_SERVER_CA = $Data\tls\server.pem  ($fp)"
Write-Host ((T "  Aufnahme-Token: KEYLEASH_ENROLL_TOKEN in " "  enrolment token: KEYLEASH_ENROLL_TOKEN in ") + $envFile)
Write-Host (T "Verwaltung: `"$Prog\keyleash-admin.cmd`" hosts | enroll-list | revoke HOST | unrevoke HOST" `
              "Administration: `"$Prog\keyleash-admin.cmd`" hosts | enroll-list | revoke HOST | unrevoke HOST")
