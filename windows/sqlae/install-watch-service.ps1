# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Richtet den Wächter der Code-Prüfung als Windows-Dienst "keyleash-watch" ein (oder entfernt ihn).
  Installs the code-check watcher as the Windows service "keyleash-watch" (or removes it).

.DESCRIPTION
  - kopiert keyleash-sqlae.exe nach "C:\Program Files\keyleash-sqlae" (nur Administratoren dürfen dort schreiben;
    der Dienst läuft als SYSTEM, sein Programm darf also nicht in einem Ordner liegen, den andere ändern können)
  - legt den Schlüssel des Wächters an, falls er fehlt (dann zuerst auf dc1 eintragen, Skript erneut ausführen)
  - mit -Dc: übernimmt per Remoting auf dc1 den neuen Ordnerstand als Freigabe (codeaccept)
  - erstellt den Dienst (automatischer Start, Neustart nach Absturz) und entfernt die alte geplante Aufgabe
    "keyleash-watch", falls vorhanden
  - Ausgaben des Dienstes: C:\ProgramData\keyleash\watch\watch.log, Zustandswechsel zusätzlich im
    Windows-Ereignisprotokoll "keyleash" (Quelle keyleash-watch; IDs 500/501 Start/Ende, 510 Code wie freigegeben,
    511 CODE VERÄNDERT mit Dateiliste, 512 wieder freigegeben, 520/521 Bericht abgelehnt/nicht möglich, 530 Fehler)

  Fällt der Dienst aus, kommen keine Berichte mehr; der Server sperrt dann nach KEYLEASH_CODE_MAX_AGE Sekunden.

.EXAMPLE
  .\install-watch-service.ps1 -Paths "C:\inetpub\meineapp" -HostName sqlserver -Dc dc1.kldemolab.intra
.EXAMPLE
  .\install-watch-service.ps1 -Paths "C:\inetpub\app1;D:\Skripte" -HostName sqlserver     # codeaccept selbst auf dc1
.EXAMPLE
  .\install-watch-service.ps1 -Remove
#>
param(
  [string]$Paths,
  [string]$HostName = $env:COMPUTERNAME.ToLower(),
  [int]$Interval = 30,
  [string]$Dc,
  [string]$InstallDir = (Join-Path $env:ProgramFiles "keyleash-sqlae"),
  [ValidateSet("de", "en")][string]$Lang = $(if ((Get-UICulture).TwoLetterISOLanguageName -eq "de") { "de" } else { "en" }),
  [switch]$Remove
)
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
function T($de, $en) { if ($Lang -eq "de") { $de } else { $en } }
function Ok($m) { Write-Host "  ✔ $m" -ForegroundColor Green }
function Info($m) { Write-Host "  · $m" }
function Fail($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }
function Native([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { & $sb } finally { $ErrorActionPreference = $old } }

$Svc = "keyleash-watch"
$WatchDir = Join-Path $env:ProgramData "keyleash\watch"
$Admin = "C:\Program Files\keyleash-server\keyleash-admin.cmd"

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail (T "Bitte PowerShell als Administrator starten." "Please run PowerShell as administrator.")
}

function Remove-WatchService {
  $s = Get-Service $Svc -ErrorAction SilentlyContinue
  if (-not $s) { return $false }
  if ($s.Status -ne "Stopped") { Stop-Service $Svc -Force; $s.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20)) }
  Native { sc.exe delete $Svc | Out-Null }
  for ($i = 0; $i -lt 20 -and (Get-Service $Svc -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
  return $true
}

if ($Remove) {
  if (Remove-WatchService) { Ok (T "Dienst $Svc entfernt" "service $Svc removed") } else { Info (T "Dienst $Svc nicht vorhanden" "service $Svc not present") }
  # Ereignisprotokoll und bisherige Einträge bleiben (Nachweis); Quelle entfernen: [Diagnostics.EventLog]::DeleteEventSource('keyleash-watch')
  Info (T "Ohne Wächter sperrt der Server nach KEYLEASH_CODE_MAX_AGE Sekunden. Code-Prüfung für diesen Rechner abschalten (auf dc1):" `
          "Without a watcher the server locks after KEYLEASH_CODE_MAX_AGE seconds. To switch the code check off for this host (on dc1):")
  Write-Host "    & `"$Admin`" code-off $HostName"
  exit 0
}

# ------------------------------------------------------------------ Prüfungen ---
if (-not $Paths) { Fail (T "-Paths fehlt, z. B. -Paths `"C:\inetpub\meineapp`"" "-Paths missing, e.g. -Paths `"C:\inetpub\myapp`"") }
$roots = $Paths.Split(";") | ForEach-Object { $_.Trim() } | Where-Object { $_ }
foreach ($r in $roots) { if (-not (Test-Path $r -PathType Container)) { Fail ((T "Ordner fehlt: " "folder missing: ") + $r) } }
$roots = $roots | ForEach-Object { (Resolve-Path $_).Path.TrimEnd("\") }
if ($Interval -lt 5) { $Interval = 5 }

$src = Join-Path $PSScriptRoot "keyleash-sqlae.exe"
$dst = Join-Path $InstallDir "keyleash-sqlae.exe"
if (-not (Test-Path $src) -and -not (Test-Path $dst)) { Fail ((T "keyleash-sqlae.exe nicht gefunden: " "keyleash-sqlae.exe not found: ") + $src) }
foreach ($r in $roots) {
  if ($InstallDir.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) {
    Info (T "Hinweis: Der Wächter liegt in einem überwachten Ordner – ein Update des Wächters gilt dann als Codeänderung." `
            "Note: the watcher lives inside a watched folder – updating it will count as a code change.")
  }
}

# ------------------------------------------------- alten Dienst / Aufgabe weg ---
$hadService = Remove-WatchService
if ($hadService) { Info (T "bisherigen Dienst $Svc angehalten und entfernt" "previous service $Svc stopped and removed") }
$task = Get-ScheduledTask -TaskName $Svc -ErrorAction SilentlyContinue
if ($task) {
  Stop-ScheduledTask -TaskName $Svc -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $Svc -Confirm:$false
  Ok (T "alte geplante Aufgabe $Svc entfernt" "old scheduled task $Svc removed")
}
# Wächter aus Demo oder Aufgabe, die noch laufen, würden mit eigenen Ordnern dazwischenmelden
Get-CimInstance Win32_Process -Filter "Name='keyleash-sqlae.exe'" | Where-Object { $_.CommandLine -match "\swatch\s" } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Info ((T "laufenden Wächter beendet (PID " "stopped running watcher (PID ") + $_.ProcessId + ")") }

# ------------------------------------------------------------------ Programm ---
if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory -Path $InstallDir | Out-Null }
if ((Test-Path $src) -and ((Resolve-Path $src).Path -ne (Join-Path (Resolve-Path $InstallDir).Path "keyleash-sqlae.exe"))) {
  Copy-Item $src $dst -Force
  Unblock-File $dst -ErrorAction SilentlyContinue
}
# Nur SYSTEM und Administratoren dürfen das Programm des Dienstes ändern
Native { icacls $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null }
Ok ((T "Programm: " "program: ") + $dst)

# ----------------------------------------------------------- Schlüssel Wächter ---
$env:KEYLEASH_LANG = $Lang
if (-not (Test-Path (Join-Path $WatchDir "watch.key"))) {
  Native { & $dst watch-init --host $HostName }
  Write-Host ""
  Info (T "Neuer Schlüssel: zuerst auf dc1 eintragen (siehe oben), dann dieses Skript erneut ausführen." `
          "New key: register it on dc1 first (see above), then run this script again.")
  exit 2
}
Ok ((T "Schlüssel des Wächters vorhanden: " "watcher key present: ") + (Join-Path $WatchDir "watch.key"))

# -------------------------------------------------- Freigabe des Ordnerstands ---
if ($Dc) {
  try {
    $out = Invoke-Command -ComputerName $Dc -ErrorAction Stop -ArgumentList $HostName -ScriptBlock {
      param($h); & "C:\Program Files\keyleash-server\keyleash-admin.cmd" codeaccept $h 2>&1 }
    $out | ForEach-Object { Info "$Dc`: $_" }
    Ok (T "Der erste Bericht des Dienstes wird als Freigabe übernommen" "the service's first report becomes the baseline")
  } catch { Fail ((T "Remoting zu $Dc nicht möglich: " "remoting to $Dc failed: ") + $_.Exception.Message.Split("`n")[0]) }
} else {
  Write-Host ""
  Info (T "Neue Ordner = neuer Stand. Auf dc1 als Administrator den aktuellen Stand freigeben, sonst sperrt der Server:" `
          "New folders = new state. On dc1, as administrator, accept the current state, otherwise the server locks:")
  Write-Host "    & `"$Admin`" codeaccept $HostName"
  Write-Host ""
}

# ---------------------------------------------------------- Ereignisprotokoll ---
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
if (Register-KeyleashEventSource "keyleash-watch") {
  Ok (T "Meldungen zusätzlich in Ereignisanzeige → Anwendungs- und Dienstprotokolle → keyleash (Quelle keyleash-watch)" `
        "messages also go to Event Viewer → Applications and Services Logs → keyleash (source keyleash-watch)")
}

# ---------------------------------------------------------------------- Dienst ---
$bin = "`"$dst`" watch --service --paths `"$($roots -join ';')`" --host $HostName --interval $Interval"
New-Service -Name $Svc -BinaryPathName $bin -DisplayName "keyleash Code-Wächter" -StartupType Automatic `
  -Description (T "Meldet die Code-Dateien der Anwendung signiert an den keyleash-Server (Code-Prüfung gegen CWE-94)." `
                  "Reports the application's code files, signed, to the keyleash server (code check against CWE-94).") | Out-Null
# Neustart nach Absturz oder Fehler-Ende: 5 s, 10 s, dann jede Minute; Zähler täglich zurücksetzen
Native { sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/10000/restart/60000 | Out-Null }
Native { sc.exe failureflag $Svc 1 | Out-Null }
# Sprache des Dienstes (Logdatei)
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc" -Name Environment -Type MultiString -Value @("KEYLEASH_LANG=$Lang")
Start-Service $Svc
Ok (T "Dienst $Svc eingerichtet und gestartet" "service $Svc installed and started")
Info ((T "überwacht: " "watching: ") + ($roots -join ", ") + (T " (alle $Interval s und sofort bei Änderungen)" " (every $Interval s and immediately on changes)"))

Start-Sleep 6
$log = Join-Path $WatchDir "watch.log"
$s = Get-Service $Svc
Info ((T "Status: " "status: ") + $s.Status)
if (Test-Path $log) { Write-Host ""; Get-Content $log -Tail 6 -Encoding UTF8 | ForEach-Object { Write-Host "    $_" } }
Write-Host ""
Info (T "Protokoll: $log   ·   Entfernen: .\install-watch-service.ps1 -Remove" "log: $log   ·   remove: .\install-watch-service.ps1 -Remove")
