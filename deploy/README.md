# keyleash im Betrieb: bestehenden WordPress-Server umstellen

*English version below.*

Das Lab zeigt das Prinzip. Dieser Ordner bringt es auf ein **bestehendes System**: Ein WordPress-Server, der
sich bisher mit einem Passwort bei seiner Datenbank anmeldet, bekommt eine Maschinenidentität im TPM. Danach
erreicht WordPress die Datenbank nur noch mit einem Kurzzeit-Zertifikat, das der keyleash-Agent alle paar
Minuten neu holt, und nur, solange der keyleash-Server die Maschine nicht gesperrt hat.

## Aufbau

```
 WordPress-Server                         keyleash-Server (eigene Maschine)
 ┌───────────────────────────┐  HTTPS    ┌──────────────────────────────┐
 │ TPM ── keyleash-agent ────┼──────────▶│ keyleash-server.service      │──▶ syslog / SIEM
 │        keyleash-wpcert    │ Tickets,  │ Freigabe neuer Maschinen     │
 │          │ Kurzzeit-Zert. │ Zertif.   │ Sperre, CA, (NetHSM)         │
 │ PHP ── db.php ──TLS───────┼──┐        │ tägliche verschlüsselte      │
 └───────────────────────────┘  │        │ Sicherung                    │
                                ▼        └──────────────────────────────┘
                     MariaDB/MySQL (lokal oder eigener Server):
                     Konto kl_<user> ohne Passwort, nur mit Zertifikat der keyleash-CA
```

| Datei | Läuft auf | Aufgabe |
|---|---|---|
| `server-install.sh` | keyleash-Server | Dienst mit HTTPS, Aufnahme nur nach Freigabe, syslog, Sicherung, Härtung per systemd |
| `keyleash-admin.py` | keyleash-Server | `hosts`, `enroll-list`, `enroll-approve`, `revoke`, `unrevoke`, `siem` |
| `keyleash-backup.sh` | keyleash-Server | verschlüsselte Sicherung (age oder GPG), täglich per Timer |
| `wp-keyleash.sh` | WordPress-Server | Bestandsaufnahme, Agent, Einführung in zwei Phasen, Notzugang, Rückbau |
| `db-prepare.sh` | Datenbankserver | TLS mit keyleash-CA, Zertifikatskonto, Passwortkonto sperren/entsperren |
| `wordpress/db.php` | WordPress | Anmeldung per Zertifikat; Betriebsarten observe, enforce, breakglass |

## 1. keyleash-Server einrichten

Eine eigene, kleine Maschine (VM genügt). Aus dem Repository, als root:

```bash
sudo bash deploy/server-install.sh --name keyleash.example.org --allow 10.0.5.0/24
```

`--name` steht im TLS-Zertifikat; die Agenten pinnen genau dieses Zertifikat. `--allow` sind die Netze, aus
denen Maschinen Tickets holen dürfen. Am Ende stehen Adresse, Fingerabdruck des Zertifikats und wo das
Aufnahme-Token liegt. Danach in `/etc/keyleash/keyleash.env`:

- **Sicherung:** `KEYLEASH_BACKUP_AGE_RECIPIENT=age1…` (oder GPG). Ohne Empfänger bricht die Sicherung ab,
  weil der Zustand ohne NetHSM Schlüssel enthält. Den privaten Schlüssel **nicht** auf dem Server aufbewahren.
- **SIEM:** `KEYLEASH_SYSLOG_ADDR=siem.example.org:514` schickt jedes Ereignis per UDP an euer SIEM.
- **SIEM-Rückkanal (optional):** `KEYLEASH_SIEM_PUB` (öffentlicher Schlüssel des SIEM, `tools/siem-revoke.py keygen`)
  und `KEYLEASH_SIEM_MAP` (welche Identitäten zu welchem Gerät gehören). Das SIEM kann dann sperren, nie freigeben.
  Am besten zusätzlich `KEYLEASH_SIEM_CIDRS` auf die Adresse des SIEM/SOAR setzen.
- **NetHSM (empfohlen):** erst `python3 /opt/keyleash/tools/nethsm-setup.py pin --url https://NETHSM:8443`
  (Zertifikat anheften, Fingerabdruck über einen sicheren Weg abgleichen, nie `--insecure`), dann
  `python3 /opt/keyleash/tools/nethsm-setup.py import --url https://NETHSM:8443`
  legt Ticket- und CA-Schlüssel ins NetHSM. Nach dem Neustart eines NetHSM: `… nethsm-setup.py unlock`.
  `import` richtet zwei Operatoren ein: `klcore` für diesen Server, `klremote` für den Signaturdienst. Die
  Passwortdateien gehören jeweils dem Dienst (`/var/lib/keyleash/server/nethsm-core.pass`,
  `/var/lib/keyleash-remotesign/nethsm-remote.pass`). Ältere Einrichtungen: `… nethsm-setup.py rbac --remove-old`.
- **Signaturdienst:** läuft als `keyleash-remotesign.service` unter eigenem Benutzer. Der Server erreicht ihn nur
  über `/run/keyleash-remotesign/remotesign.sock` und kann dort signieren lassen und sperren, aber nichts eintragen
  oder entsperren; das macht root (`remote-setup.py`, `keyleash-admin unrevoke|forget`).
  `keyleash-admin signer` zeigt den Stand. Wer schon eine Installation hat: `server-install.sh` noch einmal
  mit denselben Angaben ausführen (`--update` erneuert nur den Code). Danach Systeme ohne TPM mit
  `remote-setup.py add` neu eintragen, damit der Signaturdienst sie kennt.

## 2. WordPress-Server umstellen

Auf dem WordPress-Server, aus dem Repository, als root. Zuerst nur schauen:

```bash
sudo bash deploy/wp-keyleash.sh check
```

Zeigt WordPress-Pfad, Datenbank (lokal oder eigener Server), Webserver-Benutzer, TPM und mögliche Hürden
(`open_basedir`, ein fremdes `wp-content/db.php`).
WordPress aus dem Debian/Ubuntu-Paket (`/usr/share/wordpress`) wird erkannt; die Zugangsdaten stehen dort in
`/etc/wordpress/config-HOST.php`. Gibt es mehrere solcher Dateien: `--wp-config DATEI`. Die Sicherung der
ursprünglichen Konfiguration liegt außerhalb des Webverzeichnisses unter `/etc/keyleash/backup/`.

**Agent einrichten und Aufnahme beantragen.** Das Zertifikat des Servers (`/etc/keyleash/tls/server.pem`)
vorher auf sicherem Weg herüberkopieren:

```bash
sudo bash deploy/wp-keyleash.sh install --server https://keyleash.example.org:8743 \
     --server-cert server.pem --token TOKEN
```

Der Agent zeigt den Fingerabdruck seines Endorsement Keys. Auf dem keyleash-Server:

```bash
keyleash-admin enroll-list
keyleash-admin enroll-approve HOST FINGERABDRUCK    # Fingerabdruck mit der Anzeige vor Ort vergleichen
```

Dann auf dem WordPress-Server `sudo bash /opt/keyleash/deploy/wp-keyleash.sh enroll`.

**Phase 1 – beobachten:**

```bash
sudo bash /opt/keyleash/deploy/wp-keyleash.sh observe
```

Legt das Zertifikatskonto an, schaltet TLS in der Datenbank ein (kurzer Neustart der Datenbank) und
installiert `db.php`. WordPress nutzt ab jetzt das Zertifikat. Fällt es aus, meldet sich WordPress mit dem
bisherigen Passwort an und schreibt `db_fallback_login` nach syslog (Facility auth, Kennung `keyleash-wp`).
Es fällt also nichts aus, aber jede Lücke wird sichtbar.

*Datenbank auf eigenem Server:* `observe` legt `/root/keyleash-db-paket/` an, mit `db-prepare.sh`, der
keyleash-CA und dem genauen Befehl. Auf dem Datenbankserver ausführen, dessen Serverzertifikat zurückholen
(`/etc/keyleash/db-server.pem`, damit WordPress die Gegenstelle prüft) und `observe --db-ready` aufrufen.

**Phase 2 – durchsetzen**, wenn einige Tage keine Ersatzanmeldung aufgetaucht ist:

```bash
sudo bash /opt/keyleash/deploy/wp-keyleash.sh enforce
```

Entfernt das Passwort aus `wp-config.php` und der Sicherung und sperrt das Passwortkonto. Ab jetzt gilt: kein
gültiges Ticket, kein Zertifikat, keine Datenbank. `keyleash-admin revoke HOST` wirkt spätestens nach Ablauf
des letzten Zertifikats (Standard 300 s, `KEYLEASH_SHORTCERT_LIFETIME`).

## Geklonte Maschinen

Wird ein Server samt virtuellem TPM kopiert (Plattenzugriff auf den Host), haben alle Kopien dieselbe
Identität. Der keyleash-Server führt pro Maschine eine Höchstmarke aus Neustart-Zähler und TPM-Uhr; Kopien
können sie nicht gemeinsam lückenlos fortschreiben und werden bei der Erneuerung abgewiesen
(Rücksprung oder Parallelität). Mit `KEYLEASH_AUTO_REVOKE=1` (Standard in `server-install.sh`) sperrt der
Server die Identität selbst, sobald sich das häuft – drei Widersprüche in fünf Minuten. Damit sind alle
Kopien auf einmal draußen, ohne dass jemand ein SIEM beobachtet. `unrevoke` reicht danach nicht: Welche
Kopie die echte Maschine ist, kann der Server nicht wissen. Also `keyleash-admin forget HOST` und die echte
Maschine neu aufnehmen (`wp-keyleash.sh enroll`, Freigabe per EK-Fingerabdruck). Mit Hardware-TPM stellt
sich die Frage gar nicht: Eine Plattenkopie enthält den Schlüssel nicht und kann nicht signieren.

## Notzugang und Rückbau

- **Notzugang** (keyleash-Server ausgefallen): `wp-keyleash.sh breakglass on` fragt das Datenbank-Passwort ab,
  entsperrt das Passwortkonto und meldet jede Verbindung an syslog. `breakglass off` stellt zurück; danach
  das Passwort ändern. Deshalb gehört das Passwort **offline** in den Passwortmanager, bevor `enforce` läuft.
- **Rückbau:** `wp-keyleash.sh rollback` stellt `wp-config.php` wieder her, entfernt `db.php` und das
  Zertifikatskonto und entsperrt das Passwortkonto.
- Jede Umstellung lädt PHP-FPM bzw. Apache neu, damit der Opcache die geänderte `wp-config.php` sofort liest.

## Vorführung: simulierter Einbruch

`wp-angriff-demo.sh` zeigt ohne echten Exploit, was ein Angreifer mit Codeausführung im PHP-Prozess
(z. B. über PHP2Shell) erbeutet: Es liest als Webserver-Benutzer alles Erreichbare und probiert die Beute
später an der Datenbank aus.

```bash
sudo bash /opt/keyleash/deploy/wp-angriff-demo.sh einbruch     # in observe: Passwort wird gefunden
sudo bash /opt/keyleash/deploy/wp-angriff-demo.sh nutzen       # Passwort funktioniert dauerhaft
sudo bash /opt/keyleash/deploy/wp-keyleash.sh enforce
sudo bash /opt/keyleash/deploy/wp-angriff-demo.sh einbruch     # nur noch ein Kurzzeit-Zertifikat
#   auf dem keyleash-Server: keyleash-admin revoke HOST
sudo bash /opt/keyleash/deploy/wp-angriff-demo.sh beobachten   # bis die Beute wertlos ist
```

Die Beute lässt sich auch von einem **anderen Rechner** aus ausprobieren, so wie es ein echter Angreifer
täte. Für einen Mac als Angreifer-Workstation gibt es `wp-angriff-demo-mac.sh` (MariaDB-/MySQL-Client und
`openssl` nötig, `brew install mariadb`):

```bash
# auf dem Webserver nach dem einbruch, damit scp die Beute lesen darf:
sudo cp -r /root/keyleash-beute ~ && sudo chown -R $USER ~/keyleash-beute
# auf dem Mac:
bash wp-angriff-demo-mac.sh holen labacct@WEBSERVER
bash wp-angriff-demo-mac.sh beobachten --host VM_IP
```

`--host` ist nötig, weil die Beute als Datenbankadresse das `localhost` des Webservers nennt; vom Mac aus ist
das Ziel die Adresse der WordPress-VM. Deren Datenbank muss dafür vom Mac erreichbar sein. Ist sie nur an
`localhost` gebunden (der übliche Fall bei lokaler Datenbank), läuft dieser Teil auf dem Webserver selbst
mit `wp-angriff-demo.sh`; die Mac-Variante lohnt sich, wenn die Datenbank auf einem eigenen Server liegt.

Soll der Mac auch bei **lokaler** Datenbank übers Netz an die VM-Datenbank, gibt es dafür einen
ausdrücklich als Vorführung markierten, umkehrbaren Schalter (`demo-netzwerk.sh`). Er öffnet die Datenbank
fürs Netz und gibt die Konten gezielt für den Mac frei:

```bash
sudo bash /opt/keyleash/deploy/demo-netzwerk.sh ein --mac-ip MAC_IP --mit-passwort
#   … Vorführung auf dem Mac …
sudo bash /opt/keyleash/deploy/demo-netzwerk.sh aus     # danach: Datenbank wieder nur lokal
```

Das ist **nur für die Vorführung** gedacht: Im Betrieb bleibt die Datenbank an `localhost` gebunden und die
Host-Beschränkung der Konten ist eine zusätzliche Schutzschicht. Ohne `--mac-ip` gilt die Freigabe für jeden
Rechner – das nur in einem abgeschotteten Labornetz.

## Grenzen

- Wer root auf dem WordPress-Server hat, kann bis zur Sperre die Datenbank nutzen. keyleash macht das
  sichtbar und begrenzt es zeitlich, verhindert es aber nicht.
- Bei einer lokalen Datenbank hat root dort ohnehin Vollzugriff; den größten Gewinn bringt eine Datenbank
  auf einem eigenen Server.
- Die Sperre wirkt nicht sofort, sondern mit Ablauf des Zertifikats. Ein Sperr-Hook auf dem keyleash-Server,
  der das Konto auf dem Datenbankserver sofort sperrt (`db-prepare.sh kill-new`), ist vorbereitet, aber
  nicht automatisch eingerichtet.
- Getestet unter Ubuntu 24.04 mit Apache/mod_php, MariaDB 10.11 und Software-TPM, lokal und mit Datenbank
  über das Netz, mit WordPress von wordpress.org und aus dem Ubuntu-Paket. Mit Hardware-TPM, PHP-FPM, MySQL 8 und RHEL-Systemen noch nicht erprobt.

---

# keyleash in production: converting an existing WordPress server

The lab shows the principle; this folder applies it to an **existing system**. A WordPress server that signs
in to its database with a password gets a machine identity in the TPM. Afterwards WordPress reaches the
database only with a short-lived certificate that the keyleash agent renews every few minutes, and only as
long as the keyleash server has not revoked the machine.

## 1. Set up the keyleash server

```bash
sudo bash deploy/server-install.sh --name keyleash.example.org --allow 10.0.5.0/24
```

Then set a backup recipient (`KEYLEASH_BACKUP_AGE_RECIPIENT`), optionally `KEYLEASH_SYSLOG_ADDR` for your
SIEM, and preferably move the keys into a NetHSM (`tools/nethsm-setup.py import`).

## 2. Convert the WordPress server

```bash
sudo bash deploy/wp-keyleash.sh check
sudo bash deploy/wp-keyleash.sh install --server https://keyleash.example.org:8743 --server-cert server.pem --token TOKEN
#   on the keyleash server: keyleash-admin enroll-list / enroll-approve HOST FINGERPRINT
sudo bash /opt/keyleash/deploy/wp-keyleash.sh enroll
sudo bash /opt/keyleash/deploy/wp-keyleash.sh observe     # phase 1: certificate first, password fallback is logged
sudo bash /opt/keyleash/deploy/wp-keyleash.sh enforce     # phase 2: certificate only, password account locked
```

With a separate database server, `observe` prepares `/root/keyleash-db-paket/` with `db-prepare.sh` and the
exact command to run there; then fetch its server certificate to `/etc/keyleash/db-server.pem` and run
`observe --db-ready`.

Emergency access: `breakglass on|off` (keep the database password offline before `enforce`). Undo
everything: `rollback`. Limits as listed above: root on the WordPress host can use the database until
revocation; revocation takes effect when the last certificate expires (default 300 s). Tested on Ubuntu 24.04
(Apache/mod_php, MariaDB 10.11, software TPM, local and network database); not yet with a hardware TPM,
PHP-FPM, MySQL 8 or RHEL.
