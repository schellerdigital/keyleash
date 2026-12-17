# keyleash-Server unter Windows

*English version below.*

Der keyleash-Server (Ticket-Server, Verwaltungs-CA, Signaturdienst für Rechner ohne TPM) ist Python und läuft
auch unter Windows Server. Im Lab `kldemolab.intra` läuft er auf **dc1**.

## Einrichten (PowerShell als Administrator, im entpackten Quellstand)

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows\server\install-server.ps1 -Allow 172.16.2.0/24
```

Voraussetzung: Python 3.10 oder neuer, für alle Benutzer installiert (python.org). Das Paket `cryptography`
liegt für Python 3.10 bis 3.15 bei (`windows\server\wheelhouse`), der DC braucht dafür kein Internet.

| Wo | Was |
|---|---|
| `C:\Program Files\keyleash-server` | Programm; `keyleash-admin.cmd`, `keyleash-remote-setup.cmd`, `keyleash-siem-revoke.cmd`, `keyleash-nethsm-setup.cmd` |
| `C:\ProgramData\keyleash-server` | `keyleash.env`, `tls\server.pem` (zum Anheften auf den Clients), `state\` (Schlüssel der CA und des Ticket-Servers), `server.log` – nur SYSTEM und Administratoren |
| Geplante Aufgabe `keyleash-server` | startet beim Systemstart als SYSTEM, Neustart bei Absturz |
| Firewall | TCP 8743 nur aus `-Allow`, Domänenprofil |

Clients: `KEYLEASH_SERVER=https://dc1.kldemolab.intra:8743`, `KEYLEASH_SERVER_CA` = Kopie von `tls\server.pem`.
Aufnahme-Token: `KEYLEASH_ENROLL_TOKEN` in `keyleash.env`; jede Aufnahme zusätzlich mit
`keyleash-admin.cmd enroll-approve HOST FINGERABDRUCK` freigeben.

## Unterschiede zu Linux

- **Signaturdienst im Serverprozess.** Unter Linux kann er als eigener Prozess mit eigenem Benutzer laufen
  (Unix-Socket, SO_PEERCRED). Unter Windows gibt es diese Trennung (noch) nicht.
- **syslog** nur per UDP (`KEYLEASH_SYSLOG_ADDR=HOST:PORT`); Ereignisse stehen immer in `state\server\siem.jsonl`.
- **Windows-Ereignisprotokoll:** Alle SIEM-Ereignisse stehen zusätzlich in der Ereignisanzeige unter
  *Anwendungs- und Dienstprotokolle → keyleash*, Quelle `keyleash-server` (legt `install-server.ps1` an; 20 MB,
  älteste Einträge werden überschrieben). Typ nach Schweregrad (Information/Warnung/Fehler = info/warn/alarm),
  Text = Kurzzeile plus JSON-Datensatz. Feste Ereignis-IDs, z. B. 100 Ticket erteilt, 101 Ticket verweigert,
  142 Spaltenschlüssel geöffnet, 151 Code verändert, 152 wieder unverändert, 154 abgelehnt wegen Code-Prüfung,
  171 SIEM-Sperre, 200 Admin-Aktion (revoke, unrevoke, codeaccept …); vollständige Liste in `lib\kl\eventlog.py`.
  Damit lassen sich die Ereignisse per Windows-Ereignisweiterleitung (WEF) oder einen SIEM-Agenten einsammeln.
  Aus: `KEYLEASH_EVENTLOG=0`.
- **Hook-Skripte** (`.sh`) laufen nicht.
- **Enrolment** braucht keine tpm2-tools mehr: MakeCredential ist in Python umgesetzt (`lib/kl/credential.py`).

## Ehrlich eingeordnet: keyleash auf dem Domänencontroller

Im Lab in Ordnung. Im Betrieb gehört der keyleash-Server auf ein **eigenes, gehärtetes System der Ebene 0**:
Er hält die Schlüssel, mit denen sich Tickets und Maschinenzertifikate ausstellen lassen, und ein zusätzlicher
Netzdienst mit Python-Laufzeit vergrößert die Angriffsfläche des DC. Die Verwaltungsschnittstelle antwortet nur
auf 127.0.0.1 (siehe OWASP-A07-001) – auf einem DC melden sich viele Administratoren an. Mit einem NetHSM
(`KEYLEASH_KEYSTORE=nethsm`) liegen die Schlüssel nicht auf dem DC.

---

# keyleash server on Windows

The keyleash server is Python and also runs on Windows Server. Install with
`.\windows\server\install-server.ps1 -Allow 172.16.2.0/24` (as administrator; Python 3.10+ for all users;
`cryptography` wheels for Python 3.10–3.15 are bundled). Program in `C:\Program Files\keyleash-server`, data and
keys in `C:\ProgramData\keyleash-server` (SYSTEM and Administrators only), scheduled task `keyleash-server` at
startup as SYSTEM, firewall TCP 8743 from `-Allow` only. Differences to Linux: the signing service runs inside
the server process; syslog only via UDP; `.sh` hooks do not run; MakeCredential no longer needs tpm2-tools.
Running it on a domain controller is fine for a lab; in production use a dedicated, hardened tier-0 system or
keep the keys in a NetHSM.
