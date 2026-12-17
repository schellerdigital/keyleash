# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Live-Vorführung: SQL Server Always Encrypted mit keyleash, auf einem Rechner ohne TPM.
  Live demo: SQL Server Always Encrypted with keyleash on a machine without a TPM.

.DESCRIPTION
  Läuft auf sqlserver (PowerShell als Domänen-Admin), im Ordner mit keyleash-sqlae.exe.
  Voraussetzung: keyleash-Server auf dc1, sqlserver mit "remote-init" und "keyleash-remote-setup.cmd add"
  eingetragen (client\README-sql.md). Sperren und Entsperren laufen per PowerShell-Remoting auf dc1.

  Szenen:
    1  Die Anwendung schreibt und liest – Klartext
    2  Was SQL Server, DBA und Sicherung sehen – nur Chiffrat; der Schlüssel liegt nicht in der Datenbank
    3  Code-Injection: Angreifer legt eine Webshell ab – der Wächter meldet es, keyleash gibt keinen Schlüssel mehr
    4  Angriff erkannt, keyleash sperrt sqlserver – die Anwendung kann sofort nichts mehr entschlüsseln
    5  Bereinigt und entsperrt – alles wieder lesbar
    6  Was im SIEM steht

  Code-Prüfung (Szene 3): Die Demo startet den Wächter (keyleash-sqlae watch) für diesen Ordner und meldet ihn
  beim ersten Lauf per Remoting auf dc1 an. Im Betrieb läuft der Wächter dauerhaft als Windows-Dienst
  keyleash-watch (install-watch-service.ps1). Läuft der Dienst, hält die Demo ihn an und startet ihn am Ende wieder
  (vorher codeaccept auf dc1, damit sein Ordnerstand wieder als Freigabe gilt). -NoCodeCheck lässt Szene 3 weg.

.EXAMPLE
  .\demo-sql.ps1                     # mit Pausen zwischen den Szenen
.EXAMPLE
  .\demo-sql.ps1 -Lang en -NoPause
.EXAMPLE
  .\demo-sql.ps1 -Record demo-de.cast              # Aufnahme für ein Reel (ohne Pausen)
  # daraus ein Video (Linux oder Windows mit Python, Pillow und ffmpeg):
  #   python3 tools/cast2mp4.py demo-de.cast -o keyleash-sql-windows-de.mp4
#>
[CmdletBinding()]
param(
  [string]$Dc = "dc1.kldemolab.intra",
  [string]$HostName = "sqlserver",
  [string]$Purpose = "ae-cmk1",
  [string]$Database = "keyleash_demo",
  [ValidateSet("de", "en")][string]$Lang = "de",
  [string]$Exe = (Join-Path $PSScriptRoot "keyleash-sqlae.exe"),
  [switch]$NoPause,
  [switch]$NoCodeCheck,
  [string]$AppDir = $PSScriptRoot,
  [string]$Record = ""
)
$ErrorActionPreference = "Stop"
# keyleash-sqlae und Python schreiben UTF-8; ohne diese Zeile liest Windows PowerShell 5.1 ihre Ausgabe als
# OEM-Codepage (850) und Umlaute erscheinen falsch.
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
$OutputEncoding = New-Object Text.UTF8Encoding $false
function T($de, $en) { if ($Lang -eq "en") { $en } else { $de } }

# ---- Ausgabe: auf den Bildschirm und, mit -Record, in eine Aufnahme (asciicast v2) für ein Reel ----
$script:CastFile = $null
$script:Clock = [Diagnostics.Stopwatch]::StartNew()
$utf8 = New-Object Text.UTF8Encoding $false
if ($Record) {
  $script:CastFile = [IO.Path]::GetFullPath((Join-Path (Get-Location) $Record))
  $hdr = '{"version": 2, "width": 100, "height": 22, "title": "keyleash SQL Server Always Encrypted"}'
  [IO.File]::WriteAllText($script:CastFile, $hdr + "`n", $utf8)
  $NoPause = $true
}
$Ansi = @{ Cyan = "1;36"; Green = "32"; Red = "31"; Yellow = "33"; White = "1;37"; Gray = "0" }
function W([string]$text = "", [string]$color = "Gray") {
  Write-Host $text -ForegroundColor $color
  if ($script:CastFile) {
    $e = [char]27
    $o = if ($text) { "$e[" + $Ansi[$color] + "m" + $text + "$e[0m`r`n" } else { "`r`n" }
    $ev = ConvertTo-Json -Compress -InputObject @([math]::Round($script:Clock.Elapsed.TotalSeconds, 3), "o", $o)
    [IO.File]::AppendAllText($script:CastFile, $ev + "`n", $utf8)
  }
}
function Scene($n, $m) { W ""; W "── $n  $m ──" Cyan }
# Ausgabe von dc1 (Remoting) kommt je nach Sitzung als UTF-8 in Windows-1252 gelesen an ("âœ”" statt "✔")
function Fix-Text([string]$s) {
  if ($s -notmatch "[âÃÂ]") { return $s }
  try { return [Text.Encoding]::UTF8.GetString([Text.Encoding]::GetEncoding(1252).GetBytes($s)) } catch { return $s }
}
function Say($m) { W ("   " + (Fix-Text "$m")) Gray }
function Ok($m) { W "   ✔ $m" Green }
function Bad($m) { W "   ✘ $m" Red }
function Pause-Demo { if (-not $NoPause) { Write-Host ""; [void](Read-Host (T "   Weiter mit Enter" "   Press Enter to continue")) } }
function Native([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { & $sb } finally { $ErrorActionPreference = $old } }
# keyleash-sqlae aufrufen, Ausgabe eingerückt anzeigen, Exitcode zurückgeben
function AE { $a = $args; Native { & $Exe @a 2>&1 | ForEach-Object { W "   $_" Gray } }; return $LASTEXITCODE }

$Admin = "C:\Program Files\keyleash-server\keyleash-admin.cmd"
$Siem = "C:\ProgramData\keyleash-server\state\server\siem.jsonl"
function OnDc([scriptblock]$sb, $arg) {
  try { Invoke-Command -ComputerName $Dc -ScriptBlock $sb -ArgumentList $arg -ErrorAction Stop }
  catch { Bad ((T "Remoting zu $Dc nicht möglich: " "remoting to $Dc failed: ") + $_.Exception.Message.Split("`n")[0]); return $null }
}

if (-not (Test-Path $Exe)) { Bad ((T "keyleash-sqlae.exe fehlt: " "keyleash-sqlae.exe missing: ") + $Exe); exit 1 }
$env:KEYLEASH_LANG = $Lang
$env:KEYLEASH_SQL = "Server=localhost;Database=$Database;Integrated Security=true;Encrypt=true;TrustServerCertificate=true"
$cmk = "KL_CMK_" + $Purpose.Replace("-", "_")

# ---------------------------------------------------------------- Vorbereitung ---
W ""
W (T "keyleash · SQL Server Always Encrypted · Rechner ohne TPM, Schlüssel beim Signaturdienst auf $Dc" `
     "keyleash · SQL Server Always Encrypted · machine without a TPM, key held by the signing service on $Dc") White
Say (T "Vorbereitung: Signaturdienst erreichbar? Datenbank und Tabelle vorhanden?" "Preparation: signing service reachable? database and table present?")
$watchProc = $null
# Läuft der Wächter-Dienst, überwacht er andere Ordner: zwei Wächter für denselben Rechner würden sich die
# Freigabe gegenseitig ungültig machen. Also für die Demo anhalten, am Ende wieder starten.
$svc = if (-not $NoCodeCheck) { Get-Service keyleash-watch -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" } }
function Restore-WatchService {
  if (-not $script:svc) { return }
  [void](OnDc { param($h) & "C:\Program Files\keyleash-server\keyleash-admin.cmd" codeaccept $h 2>&1 } $HostName)
  Start-Service keyleash-watch -ErrorAction SilentlyContinue
  Write-Host ((T "Wächter-Dienst keyleash-watch wieder gestartet (Freigabe neu übernommen)" "watcher service keyleash-watch restarted (baseline re-accepted)")) -ForegroundColor DarkGray
}
if ($svc) { Stop-Service keyleash-watch -Force; Write-Host (T "   Wächter-Dienst für die Demo angehalten" "   watcher service paused for the demo") -ForegroundColor DarkGray }
if (-not $NoCodeCheck) {
  # Wächter der Code-Prüfung: Schlüssel anlegen, auf dc1 eintragen, aktuellen Stand als Freigabe übernehmen
  $wdir = Join-Path $env:ProgramData "keyleash\watch"
  if (-not (Test-Path (Join-Path $wdir "watch.key"))) { Native { & $Exe watch-init --host $HostName | Out-Null } }
  $pem = Get-Content (Join-Path $wdir "watch_pub.pem") -Raw
  $out = OnDc { param($h, $p)
    try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
    $f = [IO.Path]::GetTempFileName(); Set-Content -Path $f -Value $p -Encoding Ascii
    & "C:\Program Files\keyleash-server\keyleash-admin.cmd" code-register $h $f 2>&1
    & "C:\Program Files\keyleash-server\keyleash-admin.cmd" codeaccept $h 2>&1
    Remove-Item $f } @($HostName, $pem)
  if ($null -eq $out) { Bad (T "Code-Prüfung nicht eingerichtet – Szene 3 entfällt" "code check not set up – scene 3 skipped"); $NoCodeCheck = $true }
  else {
    Get-Process keyleash-sqlae -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID } | Stop-Process -Force -ErrorAction SilentlyContinue
    $watchProc = Start-Process -FilePath $Exe -ArgumentList @("watch", "--paths", "`"$AppDir`"", "--host", $HostName, "--interval", "10") `
                   -WindowStyle Hidden -PassThru
    Start-Sleep 4
    Say ((T "Code-Prüfung aktiv: Wächter überwacht " "code check active: watcher monitors ") + $AppDir)
  }
}
if ((AE selftest --remote $Purpose) -ne 0) {
  Bad (T "Spaltenschlüssel nicht verfügbar – Grund siehe Zeile darüber (README-sql.md)" "column key not available – see the reason above (README-sql.md)")
  if ($watchProc) { Stop-Process -Id $watchProc.Id -Force -ErrorAction SilentlyContinue }
  Restore-WatchService
  exit 1
}
[void](AE setup --remote $Purpose)
# Demo-Tabelle leeren (braucht keinen Schlüssel: gelöscht wird ohne zu entschlüsseln)
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=localhost;Database=$Database;Integrated Security=true"
$cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = "DELETE FROM dbo.Kunden"; [void]$cmd.ExecuteNonQuery(); $cn.Close()
Pause-Demo

# ---------------------------------------------------------------- 1 ---
Scene 1 (T "Die Anwendung schreibt und liest" "The application writes and reads")
Say (T "Der Treiber verschlüsselt IBAN und Notiz, bevor sie den Rechner verlassen." "The driver encrypts IBAN and note before they leave the machine.")
[void](AE add "Muster GmbH" DE89370400440532013000 (T "Zahlungsziel 30 Tage" "payment terms 30 days"))
[void](AE add "Beispiel AG" NL91ABNA0417164300)
[void](AE list)
Pause-Demo

# ---------------------------------------------------------------- 2 ---
Scene 2 (T "Was SQL Server, DBA und Sicherung sehen" "What SQL Server, DBAs and backups see")
[void](AE raw)
$cn.Open(); $cmd = $cn.CreateCommand()
$cmd.CommandText = "SELECT key_store_provider_name, key_path FROM sys.column_master_keys WHERE name = N'$cmk'"
$r = $cmd.ExecuteReader(); while ($r.Read()) { Say ((T "Spalten-Hauptschlüssel laut Datenbank: " "column master key according to the database: ") + $r.GetString(0) + " → " + $r.GetString(1)) }; $r.Close(); $cn.Close()
Ok (T "In der Datenbank steht nur, WO der Schlüssel liegt – nicht der Schlüssel. Er bleibt beim Signaturdienst (im Betrieb im NetHSM)." `
      "The database only records WHERE the key lives – not the key. It stays with the signing service (NetHSM in production).")
Pause-Demo

# ---------------------------------------------------------------- 3 ---
if (-not $NoCodeCheck) {
  Scene 3 (T "Code-Injection: Angreifer legt eine Webshell ab" "Code injection: attacker drops a web shell")
  Say (T "Über eine Lücke wie CWE-94 schreibt der Angreifer eigenen Code in den Anwendungsordner:" "Through a flaw like CWE-94 the attacker writes his own code into the application folder:")
  $shell = Join-Path $AppDir "spinstall0.aspx"
  Set-Content -Path $shell -Value '<%@ Page Language="C#" %><%-- keyleash-Demo: harmlose Attrappe einer Webshell --%>' -Encoding Ascii
  Say ("   + " + $shell)
  Start-Sleep 3
  Say (T "Die Anwendung (oder der Angreifer in ihr) will lesen:" "The application (or the attacker inside it) wants to read:")
  $rc = AE list
  if ($rc -ne 0) { Ok (T "Neue Code-Datei erkannt: kein Schlüssel mehr – ohne dass jemand eingreifen musste." "New code file detected: no more key – without anyone stepping in.") }
  else { Bad (T "UNERWARTET: lesbar trotz veränderten Codes" "UNEXPECTED: readable despite changed code") }
  Remove-Item $shell -Force
  Start-Sleep 3
  Say (T "Webshell entfernt, der Code entspricht wieder der Freigabe:" "Web shell removed, the code matches the approved state again:")
  [void](AE list)
  Pause-Demo
}

Scene 4 (T "Angriff auf sqlserver erkannt – keyleash sperrt" "Attack on sqlserver detected – keyleash revokes")
Say (T "z. B. meldet das SIEM eine ungewöhnliche Massenabfrage auf dbo.Kunden" "e.g. the SIEM reports an unusual bulk query on dbo.Kunden")
$out = OnDc { param($h) try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }; & "C:\Program Files\keyleash-server\keyleash-admin.cmd" revoke $h 2>&1 } $HostName
if ($null -eq $out) { Say (T "Bitte auf $Dc ausführen: & `"$Admin`" revoke $HostName" "Please run on ${Dc}: & `"$Admin`" revoke $HostName"); Pause-Demo }
else { $out | ForEach-Object { Say $_ } }
Say (T "Die Anwendung liest wieder:" "The application reads again:")
$rc = AE list
if ($rc -ne 0) { Ok (T "Kein Klartext mehr – sofort, ohne auf den Ablauf eines Tickets zu warten." "No more plaintext – immediately, without waiting for a ticket to expire.") }
else { Bad (T "UNERWARTET: lesbar trotz Sperre" "UNEXPECTED: readable despite revocation") }
Pause-Demo

# ---------------------------------------------------------------- 4 ---
Scene 5 (T "Bereinigt und entsperrt" "Cleaned up and reinstated")
$out = OnDc { param($h) try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }; & "C:\Program Files\keyleash-server\keyleash-admin.cmd" unrevoke $h 2>&1 } $HostName
if ($null -eq $out) { Say (T "Bitte auf $Dc ausführen: & `"$Admin`" unrevoke $HostName" "Please run on ${Dc}: & `"$Admin`" unrevoke $HostName"); Pause-Demo }
else { $out | ForEach-Object { Say $_ } }
[void](AE list)
Pause-Demo

# ---------------------------------------------------------------- 5 ---
Scene 6 (T "Was im SIEM steht" "What the SIEM records")
$EvEn = @{ remote_entschluesselt = "remote_decrypted"; anfrage_verweigert = "request_denied"; siem_gesperrt = "siem_revoked"
           code_veraendert = "code_changed"; code_wieder_unveraendert = "code_restored"; code_baseline_gesetzt = "code_baseline_set"
           remote_signiert = "remote_signed"; ticket_verweigert = "ticket_denied"; ticket_erteilt = "ticket_issued" }
$lines = OnDc { param($p) Get-Content $p -Tail 12 -Encoding UTF8 } $Siem
foreach ($l in @($lines)) {
  if (-not $l) { continue }
  try {
    $e = $l | ConvertFrom-Json
    $t = ([datetime]$e.ts).ToLocalTime().ToString("HH:mm:ss")
    $col = switch ($e.severity) { "alarm" { "Red" } "warn" { "Yellow" } default { "Gray" } }
    $ev = [string]$e.event
    if ($Lang -eq "en" -and $EvEn.ContainsKey($ev)) { $ev = $EvEn[$ev] }   # Server läuft ggf. auf Deutsch
    W ("   {0}  {1,-6} {2,-28} {3}" -f $t, $e.severity.ToUpper(), $ev, $e.host) $col
  } catch { }
}
W ""
Ok (T "Jeder Zugriff auf den Schlüssel ist sichtbar; eine Sperre wirkt sofort." "Every use of the key is visible; a revocation takes effect immediately.")
if ($script:CastFile) { Write-Host ""; Write-Host ((T "Aufnahme: " "recording: ") + $script:CastFile) -ForegroundColor Cyan }
if ($watchProc) { Stop-Process -Id $watchProc.Id -Force -ErrorAction SilentlyContinue }
Restore-WatchService
