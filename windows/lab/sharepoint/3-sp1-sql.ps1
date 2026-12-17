# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Schritt 3 – auf sp1 als Domänen-Admin ausführen.
  sp-setup zum lokalen Administrator machen und SQL Server 2022 Developer installieren.

.DESCRIPTION
  SQL Server 2022 Developer ist kostenlos und für Test und Entwicklung lizenziert; SharePoint SE verlangt
  Standard/Enterprise-Funktionsumfang, den Developer mitbringt. SQL Express wird von SharePoint nicht unterstützt.
  Medien: Installer "SQL2022-SSEI-Dev.exe" von microsoft.com > "Medien herunterladen" (ISO), ISO einbinden.

  - Instanz MSSQLSERVER, nur Datenbankmodul, Dienst läuft als virtuelles Konto (kein Passwort nötig)
  - sysadmin: <DOMÄNE>\sp-setup und der ausführende Admin
  - max. Arbeitsspeicher 4 GB (Rest für SharePoint), MAXDOP 1 (von SharePoint verlangt)

.EXAMPLE
  .\3-sp1-sql.ps1 -SqlMedia E:\
#>
#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory)][string]$SqlMedia,
  [int]$MaxMemoryMB = 4096
)
$ErrorActionPreference = "Stop"
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }

$nb = $env:USERDOMAIN
if ($nb -eq $env:COMPUTERNAME) { Die "als Domänen-Admin anmelden, nicht lokal" }
$me = "$nb\$env:USERNAME"

# --- sp-setup lokaler Admin ---
$admins = Get-LocalGroup -SID "S-1-5-32-544"
if (-not (Get-LocalGroupMember -Group $admins | Where-Object Name -eq "$nb\sp-setup")) {
  Add-LocalGroupMember -Group $admins -Member "$nb\sp-setup"
  Write-Host "  ✔ $nb\sp-setup ist lokaler Administrator"
} else { Write-Host "  · $nb\sp-setup ist schon lokaler Administrator" }

# --- SQL Server ---
if (Get-Service MSSQLSERVER -ErrorAction SilentlyContinue) {
  Write-Host "  · SQL Server (MSSQLSERVER) schon installiert"
} else {
  $setup = Join-Path $SqlMedia "setup.exe"
  if (-not (Test-Path $setup)) { Die "setup.exe nicht gefunden unter $SqlMedia" }
  Write-Host "  · SQL Server wird installiert (10–20 Minuten) …"
  $argline = "/Q /ACTION=Install /IACCEPTSQLSERVERLICENSETERMS /FEATURES=SQLENGINE /INSTANCENAME=MSSQLSERVER " +
             "/SQLSVCACCOUNT=`"NT Service\MSSQLSERVER`" /SQLSYSADMINACCOUNTS=`"$nb\sp-setup`" `"$me`" " +
             "/SQLMAXMEMORY=$MaxMemoryMB /TCPENABLED=1 /UPDATEENABLED=False"
  $p = Start-Process -FilePath $setup -ArgumentList $argline -Wait -PassThru
  if ($p.ExitCode -notin 0, 3010) {
    Die "SQL-Setup Exitcode $($p.ExitCode). Protokoll: C:\Program Files\Microsoft SQL Server\160\Setup Bootstrap\Log\Summary.txt"
  }
  Write-Host "  ✔ SQL Server installiert$(if ($p.ExitCode -eq 3010) { ' (Neustart empfohlen)' })"
}

# --- MAXDOP 1 ---
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=localhost;Integrated Security=true;Encrypt=false"
$cn.Open()
$cmd = $cn.CreateCommand()
$cmd.CommandText = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'max degree of parallelism', 1; RECONFIGURE;"
$cmd.ExecuteNonQuery() | Out-Null
$cmd.CommandText = "SELECT CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) + ' ' + CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))"
$ver = $cmd.ExecuteScalar()
$cn.Close()
Write-Host "  ✔ MAXDOP 1 gesetzt ($ver)"
Write-Host "`nWeiter: 4-sp1-sharepoint.ps1 (am besten angemeldet als $nb\sp-setup)" -ForegroundColor Cyan
