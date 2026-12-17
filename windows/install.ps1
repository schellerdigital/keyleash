# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  keyleash-Agent auf einem Windows-Server einrichten (z. B. SharePoint-Server einer Farm).
  Set up the keyleash agent on a Windows server (e.g. a SharePoint farm server).

.DESCRIPTION
  1. keyleash-agent.exe nach "C:\Program Files\keyleash", Daten nach C:\ProgramData\keyleash
     (nur SYSTEM und Administratoren)
  2. Einstellungen agent.env, angeheftetes Serverzertifikat
  3. Aufnahme (enroll): Maschinenschlüssel im TPM. Mit Freigabepflicht zeigt der erste Lauf den
     EK-Fingerabdruck; nach "keyleash-admin enroll-approve" das Skript erneut starten.
  4. Geplante Aufgabe "keyleash-agent" (beim Start, als SYSTEM): Tickets erneuern, Machine Keys rotieren

.EXAMPLE
  .\install.ps1 -Server https://keyleash.example:8743 -ServerCert .\server.pem -Token XXXX `
                -Farm spfarm -Mode sharepoint -Target "https://intranet.example"
.EXAMPLE
  .\install.ps1 -Uninstall          # Aufgabe entfernen, Daten bleiben (mit -Purge auch Daten)
#>
[CmdletBinding()]
param(
  [string]$Server,
  [string]$ServerCert,
  [string]$Token,
  [string]$HostId = $env:COMPUTERNAME.ToLower(),
  [string]$Farm = "",
  [ValidateSet("none", "webconfig", "sharepoint")][string]$Mode = "none",
  [string]$Target = "",
  [ValidateSet("de", "en")][string]$Lang = "de",
  [string]$Exe = (Join-Path $PSScriptRoot "keyleash-agent.exe"),
  [switch]$Uninstall,
  [switch]$Purge
)
$ErrorActionPreference = "Stop"
function T($de, $en) { if ($Lang -eq "en") { $en } else { $de } }
function Ok($m) { Write-Host "  ✔ $m" -ForegroundColor Green }
function Step($m) { Write-Host "`n▶ $m" -ForegroundColor Cyan }
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die (T "als Administrator ausführen" "run as administrator")
}
$Prog = Join-Path $env:ProgramFiles "keyleash"
$Data = Join-Path $env:ProgramData "keyleash"
$Task = "keyleash-agent"

if ($Uninstall) {
  Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
  Ok (T "geplante Aufgabe entfernt" "scheduled task removed")
  if ($Purge) { Remove-Item -Recurse -Force $Data, $Prog -ErrorAction SilentlyContinue; Ok (T "Programm und Daten gelöscht" "program and data deleted") }
  exit 0
}

Step (T "TPM" "TPM")
$tpm = Get-Tpm
if (-not $tpm.TpmPresent) { Die (T "kein TPM gefunden (Hyper-V: vTPM in den VM-Einstellungen aktivieren)" "no TPM found (Hyper-V: enable vTPM in the VM settings)") }
if (-not $tpm.TpmReady) { Die (T "TPM ist nicht bereit (tpm.msc prüfen)" "TPM is not ready (check tpm.msc)") }
Ok ("TPM 2.0: " + $tpm.ManufacturerIdTxt)

Step (T "Programm und Daten" "Program and data")
if (-not (Test-Path $Exe)) { Die ((T "keyleash-agent.exe fehlt: " "keyleash-agent.exe missing: ") + $Exe) }
New-Item -ItemType Directory -Force $Prog, $Data | Out-Null
Copy-Item -Force $Exe (Join-Path $Prog "keyleash-agent.exe")
# Daten nur für SYSTEM und Administratoren
icacls $Data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Ok "$Prog, $Data"

Step (T "Einstellungen" "Settings")
$envFile = Join-Path $Data "agent.env"
if (-not (Test-Path $envFile)) {
  if (-not $Server -or -not $Token) { Die (T "-Server und -Token angeben (erste Einrichtung)" "pass -Server and -Token (first setup)") }
  $lines = @(
    "# keyleash-Agent (Windows). Nach Änderungen: Aufgabe '$Task' neu starten",
    "KEYLEASH_LANG=$Lang",
    "KEYLEASH_SERVER=$Server",
    "KEYLEASH_ENROLL_TOKEN=$Token",
    "KEYLEASH_HOST_ID=$HostId",
    "KEYLEASH_TPM=tbs"
  )
  if ($ServerCert) {
    Copy-Item -Force $ServerCert (Join-Path $Data "server.pem")
    $lines += "KEYLEASH_SERVER_CA=" + (Join-Path $Data "server.pem")
  }
  if ($Farm) { $lines += "KEYLEASH_MK_FARM=$Farm", "KEYLEASH_MK_MODE=$Mode", "KEYLEASH_MK_TARGET=$Target" }
  Set-Content -Encoding UTF8 -Path $envFile -Value $lines
  Ok ((T "angelegt: " "created: ") + $envFile)
} else { Ok ((T "vorhanden, unverändert: " "present, unchanged: ") + $envFile) }
$agent = Join-Path $Prog "keyleash-agent.exe"

Step (T "Aufnahme" "Enrolment")
if (Test-Path (Join-Path $Data "agent\agent.json")) { Ok (T "schon aufgenommen" "already enrolled") }
else {
  & $agent enroll
  if ($LASTEXITCODE -eq 3) {
    Write-Host ("  " + (T "Nach der Freigabe dieses Skript erneut starten." "After approval, run this script again."))
    exit 3
  }
  if ($LASTEXITCODE -ne 0) { Die (T "Aufnahme fehlgeschlagen" "enrolment failed") }
}
& $agent renew
if ($LASTEXITCODE -ne 0) { Die (T "kein Ticket" "no ticket") }

Step (T "Geplante Aufgabe (Dauerbetrieb)" "Scheduled task (continuous operation)")
$log = Join-Path $Data "agent.log"
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"`"$agent`" run >> `"$log`" 2>&1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $Task
Ok ((T "läuft; Protokoll: " "running; log: ") + $log)
& $agent status
