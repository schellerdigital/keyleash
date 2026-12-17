# SQL Server Always Encrypted mit keyleash

*English version below.*

Always Encrypted verschlüsselt einzelne Spalten im Client-Treiber. SQL Server speichert und sieht nur Chiffrat.
Den Schlüssel dazu (Spalten-Hauptschlüssel, CMK) hält die Anwendung, nicht die Datenbank. Mit keyleash liegt
dieser Schlüssel **nicht exportierbar im TPM des Anwendungsservers** und ist **nur mit gültigem Ticket**
nutzbar.

| Wer | Sieht |
|---|---|
| Anwendung auf dem aufgenommenen Server mit gültigem Ticket | Klartext |
| SQL Server, DBA, Sicherung, gestohlene `.mdf` | nur Chiffrat |
| Angreifer, der die Datenbank-Metadaten ändert (eigenen Spaltenschlüssel unterschieben) | wird erkannt: Signatur des TPM fehlt |
| Anwendungsserver nach SIEM-Sperre, sobald sein Ticket abgelaufen ist | nichts mehr – das TPM öffnet den Spaltenschlüssel nicht |
| Kopie der Schlüsseldateien auf einem anderen Rechner | nichts – der Schlüssel ist an dieses TPM gebunden |

## Wie es funktioniert

- `keyleash-agent ae-key cmk1` erzeugt im TPM einen RSA-Schlüssel mit derselben Policy wie der
  Maschinenschlüssel: Ticket des keyleash-Servers + Prozessgeheimnis.
- `keyleash-sqlae` registriert den Anbieter **KEYLEASH_TPM** im Treiber (Microsoft.Data.SqlClient) und meldet den
  CMK in der Datenbank an (`KEY_PATH = 'keyleash:cmk1'`). Der Spaltenschlüssel (AES-256) wird mit dem
  öffentlichen Teil verschlüsselt und **im TPM signiert**.
- Beim Lesen öffnet das TPM den Spaltenschlüssel (RSA-OAEP-SHA256), aber nur, wenn das Ticket gilt.
- Geöffnete Spaltenschlüssel hält der Treiber zwischen; `KEYLEASH_AE_CACHE_S` (Standard 0) legt fest, wie lange.
  Je kürzer, desto schneller wirkt eine Sperre, desto öfter fragt der Treiber das TPM.

**Ehrlich eingeordnet:** Eine Sperre wirkt, wenn das letzte Ticket abläuft (Laufzeit `KEYLEASH_TTL` des
Servers, Standard 600 s). Wer bis dahin Code als die Anwendung ausführt, kann lesen, was die Anwendung lesen
darf. Vorhandene Spalten verschlüsselt der SSMS-Assistent nicht mit eigenen Anbietern; die Demo legt eine neue
Tabelle an. Secure Enclaves werden nicht unterstützt.

## Im Windows-Lab (kldemolab.intra)

Annahme: Die Anwendung läuft auf einem eigenen, domänenverbundenen Rechner mit TPM/vTPM (z. B. `app1`),
nicht auf dem SQL Server selbst. Sonst hätte der Datenbankserver Schlüssel und Daten zugleich.

1. **sqlserver** (172.16.2.20): TCP 1433 aus dem Lab-Netz erlauben, Admin-Konto mit sysadmin-Recht.
   ```powershell
   New-NetFirewallRule -DisplayName "SQL Server 1433" -Direction Inbound -Protocol TCP -LocalPort 1433 -Profile Domain -Action Allow
   ```
2. **app1**, PowerShell als Administrator: Agent einrichten wie gehabt (`install.ps1 … -Mode none`), dann
   ```powershell
   cd C:\keyleash-windows            # entpacktes Paket (keyleash-sqlae.exe liegt hier)
   & "C:\Program Files\keyleash\keyleash-agent.exe" ae-key cmk1
   $env:KEYLEASH_SQL = "Server=sqlserver.kldemolab.intra;Database=keyleash_demo;Integrated Security=true;Encrypt=true;TrustServerCertificate=true"
   .\keyleash-sqlae.exe selftest
   .\keyleash-sqlae.exe setup --cmk cmk1
   .\keyleash-sqlae.exe add "Muster GmbH" DE89370400440532013000 "Zahlungsziel 30 Tage"
   .\keyleash-sqlae.exe list
   .\keyleash-sqlae.exe raw
   ```
   `TrustServerCertificate=true` nur im Lab; mit einem Serverzertifikat der eigenen CA entfällt es.
3. Auf **sqlserver** in SSMS `SELECT * FROM keyleash_demo.dbo.Kunden`: IBAN und Notiz sind Chiffrat, auch mit
   eingeschaltetem „Always Encrypted“ in SSMS (SSMS kennt den Anbieter nicht und hat kein Ticket).
4. Sperre: auf dem keyleash-Server `keyleash-admin revoke app1` (oder über den SIEM-Rückkanal). Nach Ablauf des
   Tickets meldet `list`: *Spaltenschlüssel lässt sich nicht öffnen – TPM verweigert*. Entsperren:
   `keyleash-admin unrevoke app1`.

Die Schlüsseldateien liegen in `C:\ProgramData\keyleash\agent` (nur SYSTEM und Administratoren). Im Lab läuft
`keyleash-sqlae` deshalb als Administrator; eine echte Anwendung bekäme Lesezugriff nur auf ihre `ae-*.auth`.

Unter Linux vorführbar mit `demos/95-sql-always-encrypted.sh` (swtpm, .NET 8 SDK, SQL Server z. B. im
Docker-Container, Verbindung in `KEYLEASH_SQL`).

## Ohne TPM: Schlüssel im NetHSM (Nitrokey-Ansatz)

Für Rechner ohne TPM, etwa eine VM ohne vTPM. Der Spalten-Hauptschlüssel liegt dann **beim keyleash-Signaturdienst,
im Betrieb im Nitrokey NetHSM** (Zweck `ae-…`, RSA-2048, Operator `klremote`). Auf dem Rechner liegt nur ein
**Anmeldeschlüssel** (Ed25519, unter Windows zusätzlich per DPAPI an den Rechner gebunden). Jedes Öffnen eines
Spaltenschlüssels prüft der Server: Anmeldung, Absenderadresse, Nonce, Sperre, Betriebsfenster und Menge
(`KEYLEASH_REMOTE_DECRYPT_LIMIT`, Standard 120 je System und Stunde). Anbieter: **KEYLEASH_REMOTE**,
Schlüsselpfad `keyleash-remote:ae-cmk1`.

| | mit TPM (`KEYLEASH_TPM`) | ohne TPM (`KEYLEASH_REMOTE`) |
|---|---|---|
| Spalten-Hauptschlüssel | im TPM des Anwendungsservers | im NetHSM beim keyleash-Server |
| Sperre wirkt | wenn das letzte Ticket abläuft | sofort |
| keyleash-Server nicht erreichbar | Lesen bis Ticketablauf möglich | kein Öffnen neuer Spaltenschlüssel |
| Was über das Netz geht | nichts Geheimes | der geöffnete Spaltenschlüssel (nur über HTTPS mit angeheftetem Zertifikat) |

### Im Lab: keyleash-Server auf dc1, Anwendung auf sqlserver (172.16.2.20, kein TPM)

Zuerst auf **dc1** den keyleash-Server einrichten: `windows/server/README.md`
(`install-server.ps1 -Allow 172.16.2.0/24`). Dann `C:\ProgramData\keyleash-server\tls\server.pem` von dc1 nach
sqlserver kopieren.

Auf **sqlserver**, PowerShell als Administrator, im entpackten Paket:

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\keyleash | Out-Null
Copy-Item .\server.pem C:\ProgramData\keyleash\server.pem          # TLS-Zertifikat von dc1
Set-Content -Encoding UTF8 C:\ProgramData\keyleash\agent.env @(
  "KEYLEASH_SERVER=https://dc1.kldemolab.intra:8743",
  "KEYLEASH_SERVER_CA=C:\ProgramData\keyleash\server.pem")
.\keyleash-sqlae.exe remote-init --host sqlserver
```

Die Datei `C:\ProgramData\keyleash\remote\client_pub.pem` nach **dc1** kopieren und dort eintragen
(PowerShell als Administrator; mit NetHSM fragt es das NetHSM-Administrator-Passwort ab; `--ip` ist die
Adresse, die dc1 von sqlserver sieht):

```powershell
& "C:\Program Files\keyleash-server\keyleash-remote-setup.cmd" add sqlserver --purpose ae-cmk1 --client-pub C:\temp\client_pub.pem --ip 172.16.2.20
```

Ohne NetHSM liegt der Spalten-Hauptschlüssel als Datei in `C:\ProgramData\keyleash-server\state` auf dc1
(nur SYSTEM und Administratoren). Mit NetHSM (`KEYLEASH_KEYSTORE=nethsm`) verlässt er das Gerät nie.

Wieder auf **sqlserver**:

```powershell
$env:KEYLEASH_SQL = "Server=localhost;Database=keyleash_demo;Integrated Security=true;Encrypt=true;TrustServerCertificate=true"
.\keyleash-sqlae.exe selftest --remote ae-cmk1
.\keyleash-sqlae.exe setup --remote ae-cmk1
.\keyleash-sqlae.exe add "Muster GmbH" DE89370400440532013000 "Zahlungsziel 30 Tage"
.\keyleash-sqlae.exe list
.\keyleash-sqlae.exe raw
```

Sperren auf **dc1**: `& "C:\Program Files\keyleash-server\keyleash-admin.cmd" revoke sqlserver` – das nächste
`list` scheitert sofort mit *Signaturdienst verweigert: system_gesperrt*. Entsperren: `… unrevoke sqlserver`.

**Ehrlich eingeordnet:** Läuft die Anwendung auf dem SQL Server selbst, schützt Always Encrypted vor Sicherungen,
gestohlenen Datenbankdateien und DBAs ohne Administratorrechte auf dem Rechner, nicht vor einem lokalen
Administrator: Der kann den Anmeldeschlüssel benutzen, solange der Rechner nicht gesperrt ist. Eine Kopie des
Anmeldeschlüssels nützt woanders nichts (DPAPI, Absenderadresse); jeder Zugriff steht im SIEM
(`remote_entschluesselt`). Der Treiber hält geöffnete Spaltenschlüssel `KEYLEASH_AE_CACHE_S` Sekunden; im Betrieb
z. B. 300 statt 0, damit nicht jede Abfrage den Signaturdienst fragt.

Unter Linux vorführbar mit `demos/96-sql-ohne-tpm.sh`.

## Code-Prüfung: Schlüssel nur bei unverändertem Code (gegen Code-Injection, CWE-94)

Wer über eine Lücke eigenen Code in die Anwendung bringt (Webshell wie `spinstall0.aspx`, getauschte DLL,
geändertes Skript), soll den Schlüssel nicht benutzen können. Dafür meldet ein **Wächter** – ein eigener Prozess,
im Betrieb der Windows-Dienst `keyleash-watch` unter SYSTEM – laufend die SHA-256-Liste der Code-Dateien der Anwendung, signiert mit seinem eigenen
Schlüssel. Der keyleash-Server gibt Tickets, Signaturen und Spaltenschlüssel nur heraus, solange die Liste der
freigegebenen entspricht und der letzte Bericht höchstens `KEYLEASH_CODE_MAX_AGE` Sekunden alt ist (Standard 60).
Neue, geänderte oder entfernte Dateien lösen den Alarm `code_veraendert` mit den Dateinamen aus; Bericht aus →
`code_bericht_fehlt`. Mit `KEYLEASH_CODE_STRICT=1` sperrt der Server das System zusätzlich.

```powershell
# 1. sqlserver (als Administrator): Schlüssel des Wächters
.\keyleash-sqlae.exe watch-init --host sqlserver            # -> C:\ProgramData\keyleash\watch\watch_pub.pem
# 2. dc1: eintragen
& "C:\Program Files\keyleash-server\keyleash-admin.cmd" code-register sqlserver C:\klinst\watch_pub.pem
# 3. sqlserver: Wächter als Windows-Dienst "keyleash-watch" (SYSTEM, automatischer Start, Neustart nach Absturz)
.\install-watch-service.ps1 -Paths "C:\inetpub\meineapp" -HostName sqlserver -Dc dc1.kldemolab.intra
```

Das Skript kopiert `keyleash-sqlae.exe` nach `C:\Program Files\keyleash-sqlae` (nur Administratoren dürfen dort
schreiben – wichtig, weil der Dienst als SYSTEM läuft), richtet den Dienst ein, entfernt eine alte geplante Aufgabe
`keyleash-watch` und gibt mit `-Dc` per Remoting den neuen Ordnerstand frei (`codeaccept`); ohne `-Dc` zeigt es den
Befehl für dc1 an. Mehrere Ordner: `-Paths "C:\inetpub\app1;D:\Skripte"`. Protokoll:
`C:\ProgramData\keyleash\watch\watch.log`. Entfernen: `.\install-watch-service.ps1 -Remove`.
Zustandswechsel stehen zusätzlich in der Ereignisanzeige unter *Anwendungs- und Dienstprotokolle → keyleash*,
Quelle `keyleash-watch`: 500/501 Dienst gestartet/beendet, 510 Code wie freigegeben, **511 CODE VERÄNDERT** (Fehler,
mit Liste neuer, geänderter und entfernter Dateien), 512 wieder wie freigegeben, 520 Bericht vom Server abgelehnt,
521 Bericht nicht möglich (z. B. Server nicht erreichbar; höchstens alle 10 Minuten), 530 Dienst mit Fehler beendet.
Auf dc1 schreibt der Server alle SIEM-Ereignisse in dasselbe Protokoll (Quelle `keyleash-server`).
Läuft der Dienst, hält `demo-sql.ps1` ihn während der Demo an und startet ihn danach wieder.

Der erste Bericht wird zur Freigabe. Nach einem regulären Update: `keyleash-admin.cmd codeaccept sqlserver` (der
nächste Bericht wird die neue Freigabe). Abschalten: `keyleash-admin.cmd code-off sqlserver`. Geprüfte Dateien:
`KEYLEASH_CODE_PATTERNS` (Standard u. a. `*.exe;*.dll;*.aspx;*.php;*.ps1;*.js;*.py;*.config`).

**Ehrlich eingeordnet:** Die Code-Prüfung erkennt Code, der als Datei landet. Code, der nur im Speicher läuft
(z. B. eine Injection, die direkt ausgeführt wird, ohne etwas abzulegen), ändert keine Datei – dagegen helfen das
SIEM (Verhalten der Anwendung) und der Rückkanal. Zwischen Ablage und Bericht liegt meist weniger als eine Sekunde
(der Wächter reagiert auf Dateiänderungen), höchstens das Prüfintervall. Läuft die Anwendung als Administrator,
kann sie den Wächter beenden; das fällt als `code_bericht_fehlt` auf und sperrt den Schlüssel ebenfalls.
`demo-sql.ps1` führt das in Szene 3 vor.

---

# SQL Server Always Encrypted with keyleash

Always Encrypted encrypts selected columns inside the client driver; SQL Server only stores ciphertext. With
keyleash the column master key lives **non-exportably in the application server's TPM** and works **only with a
valid ticket**. The database server, DBAs and backups see ciphertext; a planted column encryption key is
rejected because the TPM signature is missing; a revoked application server can no longer open the column key
once its ticket expires; copied key files are useless on another machine.

`keyleash-agent ae-key cmk1` creates the key; `keyleash-sqlae` registers the **KEYLEASH_TPM** provider with
Microsoft.Data.SqlClient, sets up CMK/CEK and a demo table, and can `add`, `list` (application view) and `raw`
(DBA view). Revocation takes effect when the last ticket expires (`KEYLEASH_TTL`, default 600 s). Existing
columns cannot be encrypted with custom providers through the SSMS wizard; secure enclaves are not supported.
Linux demo: `demos/95-sql-always-encrypted.sh`.

**Without a TPM** (e.g. a VM without vTPM): provider **KEYLEASH_REMOTE**, key path `keyleash-remote:ae-cmk1`. The
column master key lives with the keyleash signing service (Nitrokey NetHSM in production); the machine only holds
an Ed25519 sign-in key (DPAPI-protected on Windows). Every column-key opening is checked by the server (sign-in,
source address, nonce, revocation, operating window, volume). Revocation takes effect immediately.
`keyleash-sqlae remote-init --host NAME`, then on the server `tools/remote-setup.py add NAME --purpose ae-cmk1
--client-pub client_pub.pem --ip ADDRESS`, then `setup --remote ae-cmk1`. Linux demo: `demos/96-sql-ohne-tpm.sh`.

**Code check (against code injection, CWE-94):** a separate watcher process (`keyleash-sqlae watch`, SYSTEM in
production, own key) continuously reports the SHA-256 list of the application's code files. The server releases
tickets, signatures and column keys only while that list matches the approved one and the last report is fresh.
A dropped web shell, swapped DLL or modified script locks the key and raises `code_changed` with the file names.
In-memory-only injection is not covered; that is the SIEM's job. `keyleash-admin codeaccept HOST` approves an update.
Run it as the Windows service `keyleash-watch`: `install-watch-service.ps1 -Paths "C:\inetpub\myapp" -HostName NAME
[-Dc SERVER]` (copies the binary to Program Files, auto start, restart on failure, log in
`C:\ProgramData\keyleash\watch\watch.log`, state changes also in the Windows event log "keyleash", source
`keyleash-watch`, e.g. 511 = code changed; `-Remove` uninstalls).
