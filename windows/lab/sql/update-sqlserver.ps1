# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  keyleash auf sqlserver auf ein neues Windows-Paket umstellen.

.DESCRIPTION
  Alles, was sqlserver ausmacht – Anmeldeschlüssel, Einstellungen (agent.env), Zertifikat von dc1, Schlüssel des
  Wächters – liegt in C:\ProgramData\keyleash und bleibt unberührt. Das Paket enthält nur Programme und Skripte.
  Deshalb wird nichts kopiert: Das neue Paket wird in einen eigenen Ordner entpackt, und ab dann arbeitest du
  in dessen Ordner "client". Der alte Ordner kann bleiben oder gelöscht werden.

  Schritte:
    1. ZIP entpacken (falls noch nicht geschehen) und Download-Sperre aufheben
    2. laufende keyleash-sqlae-Prozesse des alten Pakets beenden (z. B. einen Wächter)
    3. prüfen: Einstellungen und Anmeldeschlüssel vorhanden, Signaturdienst auf dc1 antwortet

.EXAMPLE
  .\update-sqlserver.ps1 -Zip C:\klinst\keyleash-windows-20261211.zip
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Zip,
  [string]$Purpose = "ae-cmk1",
  [string]$Database = "keyleash_demo"
)
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
function Ok($m) { Write-Host "  ✔ $m" -ForegroundColor Green }
function Info($m) { Write-Host "  · $m" -ForegroundColor Gray }
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }
function Step($m) { Write-Host "`n▶ $m" -ForegroundColor Cyan }

# ------------------------------------------------------------ 1. Entpacken ---
Step "Neues Paket"
if (-not (Test-Path $Zip)) { Die "ZIP nicht gefunden: $Zip" }
$Zip = (Resolve-Path $Zip).Path
Unblock-File $Zip
$dest = Join-Path (Split-Path $Zip) ([IO.Path]::GetFileNameWithoutExtension($Zip))
if (-not (Test-Path (Join-Path $dest "keyleash-windows\client\keyleash-sqlae.exe"))) {
  Expand-Archive -Path $Zip -DestinationPath $dest -Force
  Ok "entpackt nach $dest"
} else { Info "schon entpackt: $dest" }
$client = Join-Path $dest "keyleash-windows\client"
Get-ChildItem $client -File | Unblock-File
Ok "Programmordner ab jetzt: $client"

# ------------------------------------------------------------ 2. Alte Prozesse ---
Step "Laufende keyleash-Programme"
$old = @(Get-Process keyleash-sqlae -ErrorAction SilentlyContinue)
if ($old.Count) { $old | Stop-Process -Force; Ok ("beendet: " + $old.Count + " Prozess(e), z. B. ein Wächter aus dem alten Paket") }
else { Info "keine laufen" }

# ------------------------------------------------------------ 3. Prüfen ---
Step "Bestehende Einrichtung (C:\ProgramData\keyleash)"
$data = Join-Path $env:ProgramData "keyleash"
foreach ($f in "agent.env", "server.pem", "remote\client.key", "remote\host") {
  if (Test-Path (Join-Path $data $f)) { Ok "$f vorhanden" } else { Die "$f fehlt in $data – Einrichtung siehe client\README-sql.md" }
}
Get-Content (Join-Path $data "agent.env") | Where-Object { $_ -match "^KEYLEASH_SERVER=" } | ForEach-Object { Info $_ }

Step "Signaturdienst auf dc1"
$exe = Join-Path $client "keyleash-sqlae.exe"
$env:KEYLEASH_SQL = "Server=localhost;Database=$Database;Integrated Security=true;Encrypt=true;TrustServerCertificate=true"
$old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
$out = & $exe selftest --remote $Purpose 2>&1
$rc = $LASTEXITCODE
$ErrorActionPreference = $old
$out | ForEach-Object { Write-Host "    $_" }
if ($rc -eq 0) { Ok "sqlserver kann Spaltenschlüssel öffnen" }
elseif ("$out" -match "code_") { Info "Code-Prüfung ist für sqlserver schon aktiv – demo-sql.ps1 richtet sie beim Start neu ein" }
else { Die "Signaturdienst antwortet nicht wie erwartet (siehe oben)" }

Write-Host ""
Write-Host "Fertig. Weiter mit:" -ForegroundColor Cyan
Write-Host "  cd `"$client`""
Write-Host "  .\demo-sql.ps1"
Write-Host "(dc1 muss vorher ebenfalls aktualisiert sein, sonst fehlt dort die Code-Prüfung für Szene 3.)"
