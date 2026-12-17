#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# keyleash-Server für den Betrieb einrichten (eigene Maschine, als root, aus dem Repository).
# Set up the keyleash server for production (dedicated machine, as root, from the repository).
#
#   sudo bash deploy/server-install.sh --name NAME [--listen 0.0.0.0:8743] --allow CIDR[,CIDR]
#                                      [--lang de|en] [--syslog HOST:PORT]
#     NAME   Name oder IP, unter der die Agenten den Server erreichen (steht im TLS-Zertifikat)
#     --allow  Netze, aus denen Maschinen Tickets anfragen dürfen, z. B. 10.0.5.0/24
#   sudo bash deploy/server-install.sh --update     nur den Code in /opt/keyleash erneuern
#   sudo bash deploy/server-install.sh --status
#
# Ergebnis / result:
#   /opt/keyleash            Code, root-eigen (Dienst kann ihn nicht ändern)
#   /etc/keyleash/           keyleash.env (0640), tls/server.pem (Zertifikat zum Pinnen), tls/server-key.pem
#   /var/lib/keyleash        Zustand (0700, Benutzer keyleash): Schlüssel, CA, Maschinen, SIEM-Log
#   /etc/keyleash-remotesign/, /var/lib/keyleash-remotesign   Signaturdienst (Benutzer keyleash-remotesign)
#   keyleash-server.service  HTTPS, Aufnahme nur mit Freigabe, SIEM an syslog
#   keyleash-remotesign.service  Signaturdienst für Systeme ohne TPM, eigener Prozess und Benutzer;
#                            nimmt nur über /run/keyleash-remotesign/remotesign.sock Aufträge an
#   keyleash-backup.timer    tägliche, verschlüsselte Sicherung (Empfänger in keyleash.env eintragen)
#   keyleash-admin           Verwaltung: hosts, enroll-list/-approve, revoke, siem
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$PATH:/usr/sbin:/sbin"
OPT=/opt/keyleash ETC=/etc/keyleash VAR=/var/lib/keyleash USR=keyleash
SUSR=keyleash-remotesign SETC=/etc/keyleash-remotesign SVAR=/var/lib/keyleash-remotesign
NAME="" LISTEN=0.0.0.0:8743 ALLOW="" LANGSEL=${KEYLEASH_LANG:-de} SYSLOG_ADDR="" MODE=install
while [ $# -gt 0 ]; do
  case "$1" in
    --name) NAME=$2; shift 2 ;; --listen) LISTEN=$2; shift 2 ;; --allow) ALLOW=$2; shift 2 ;;
    --lang) LANGSEL=$2; shift 2 ;; --syslog) SYSLOG_ADDR=$2; shift 2 ;;
    --update) MODE=update; shift ;; --status) MODE=status; shift ;;
    -h|--help) sed -n '3,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unbekannt / unknown: $1"; exit 2 ;;
  esac
done
export KEYLEASH_LANG=$LANGSEL
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
step() { echo; echo "▶ $*"; }
ok()   { echo "  ✔ $*"; }
warn() { echo "  ! $*"; }
die()  { echo "  ✘ $*" >&2; exit 1; }
have_systemd() { [ -d /run/systemd/system ]; }
[ "$(id -u)" = 0 ] || die "$(t 'als root ausführen (sudo)' 'run as root (sudo)')"
[ -f "$SRC/server/authz_server.py" ] || die "$(t 'aus dem keyleash-Repository aufrufen' 'run from the keyleash repository')"

install_code() {
  mkdir -p "$OPT"
  ( cd "$SRC" && tar --exclude=./state --exclude=./dist --exclude=./keyleash.env --exclude='*.pyc' --exclude=__pycache__ -cf - . ) | tar -C "$OPT" -xf -
  chown -R root:root "$OPT"; chmod -R u=rwX,go=rX "$OPT"
  find "$OPT" -type f \( -name '*.sh' -o -name '*.py' \) -exec chmod 755 {} +
  ln -sf "$OPT/deploy/keyleash-admin.py" /usr/local/sbin/keyleash-admin
  ln -sf "$OPT/deploy/keyleash-backup.sh" /usr/local/sbin/keyleash-backup
  ok "$(t 'Code' 'code') → $OPT ($(t 'root-eigen' 'owned by root'))"
}

if [ $MODE = status ]; then
  have_systemd && systemctl --no-pager status keyleash-server | head -5 || true
  [ -f "$ETC/tls/server.pem" ] && echo "TLS SHA-256: $(openssl x509 -in "$ETC/tls/server.pem" -noout -fingerprint -sha256 | cut -d= -f2)"
  keyleash-admin hosts || true; exit 0
fi
if [ $MODE = update ]; then
  step "$(t 'Code erneuern' 'Updating code')"; install_code
  have_systemd && { systemctl restart keyleash-remotesign 2>/dev/null || true; systemctl restart keyleash-server; } \
    && ok "$(t 'Dienste neu gestartet' 'services restarted')"; exit 0
fi

[ -n "$NAME" ] || die "$(t '--name fehlt (DNS-Name oder IP des Servers)' '--name missing (DNS name or IP of the server)')"
[ -n "$ALLOW" ] || die "$(t '--allow fehlt (Netze der Maschinen, z. B. 10.0.5.0/24)' '--allow missing (networks of the machines, e.g. 10.0.5.0/24)')"

step "$(t 'Pakete' 'Packages')"
if command -v apt-get >/dev/null; then
  P="python3 python3-cryptography tpm2-tools openssl curl"
  dpkg -s $P >/dev/null 2>&1 || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $P >/dev/null; }
elif command -v dnf >/dev/null; then
  P="python3 python3-cryptography tpm2-tools openssl curl"; rpm -q $P >/dev/null 2>&1 || dnf install -y -q $P >/dev/null
else die "$(t 'nur apt- oder dnf-Systeme' 'apt or dnf systems only')"; fi
ok "$P"

step "$(t 'Benutzer, Ordner, Code' 'User, directories, code')"
id "$USR" >/dev/null 2>&1 || useradd --system --home-dir "$VAR" --shell /usr/sbin/nologin "$USR"
mkdir -p "$VAR" "$ETC/tls"; chown "$USR:$USR" "$VAR"; chmod 700 "$VAR"
chown root:"$USR" "$ETC" "$ETC/tls"; chmod 750 "$ETC" "$ETC/tls"
# Signaturdienst: eigener Benutzer. Der Server ist Mitglied seiner Gruppe und darf so an den Socket,
# aber nicht in dessen Zustand (0700) und nicht an dessen NetHSM-Passwort.
id "$SUSR" >/dev/null 2>&1 || useradd --system --home-dir "$SVAR" --shell /usr/sbin/nologin "$SUSR"
usermod -aG "$SUSR" "$USR"
mkdir -p "$SVAR" "$SETC"; chown "$SUSR:$SUSR" "$SVAR"; chmod 700 "$SVAR"
chown root:"$SUSR" "$SETC"; chmod 750 "$SETC"
install_code

step "$(t 'TLS-Zertifikat des Servers' 'Server TLS certificate')"
if [ ! -f "$ETC/tls/server.pem" ]; then
  if [[ "$NAME" =~ ^[0-9.]+$|: ]]; then SAN="IP:$NAME"; else SAN="DNS:$NAME"; fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 -subj "/CN=$NAME" \
    -addext "subjectAltName=$SAN,IP:127.0.0.1,DNS:localhost" -addext "extendedKeyUsage=serverAuth" \
    -keyout "$ETC/tls/server-key.pem" -out "$ETC/tls/server.pem" 2>/dev/null
  chown root:"$USR" "$ETC/tls/server-key.pem"; chmod 640 "$ETC/tls/server-key.pem"; chmod 644 "$ETC/tls/server.pem"
  ok "$(t 'erzeugt' 'created') ($SAN, $(t '825 Tage' '825 days'))"
else ok "$(t 'vorhanden' 'present'): $ETC/tls/server.pem"; fi
FP=$(openssl x509 -in "$ETC/tls/server.pem" -noout -fingerprint -sha256 | cut -d= -f2)

step "$(t 'Einstellungen' 'Settings') ($ETC/keyleash.env)"
if [ ! -f "$ETC/keyleash.env" ]; then
  TOKEN=$(openssl rand -hex 24)
  cat > "$ETC/keyleash.env" <<EOF
# keyleash-Server im Betrieb (deploy/server-install.sh). Nach Änderungen: systemctl restart keyleash-server
KEYLEASH_LANG=$LANGSEL
KEYLEASH_STATE=$VAR
KEYLEASH_LISTEN=$LISTEN
KEYLEASH_TLS_CERT=$ETC/tls/server.pem
KEYLEASH_TLS_KEY=$ETC/tls/server-key.pem
KEYLEASH_ALLOWED_CIDRS=$ALLOW
# Aufnahme: gemeinsames Token UND Freigabe je Maschine (keyleash-admin enroll-approve)
KEYLEASH_ENROLL_TOKEN=$TOKEN
KEYLEASH_ENROLL_APPROVAL=1
# SIEM: jedes Ereignis zusätzlich an syslog (lokal, oder HOST:PORT per UDP)
KEYLEASH_SYSLOG=1
KEYLEASH_SYSLOG_ADDR=$SYSLOG_ADDR
# Klone: 3 Widersprüche (Uhr-Rücksprung, Parallelität) in 5 min sperren die Identität automatisch;
# aufheben nur über Neuaufnahme (keyleash-admin forget HOST, dann enroll mit EK-Freigabe)
KEYLEASH_AUTO_REVOKE=1
KEYLEASH_AUTO_REVOKE_COUNT=3
KEYLEASH_AUTO_REVOKE_WINDOW=300
# Menge/Missbrauch: wiederholtes Überschreiten der weichen Grenze (REMOTE_DECRYPT_LIMIT bzw. Signaturvolumen)
# sperrt die Identität hart (sonst läuft es beim Fensterwechsel weiter). Opt-in, da eine falsche Sperre einen
# echten Dienst abschaltet; die weiche Grenze gehört über die legitime Spitze gesetzt. Rücknahme per unrevoke.
#KEYLEASH_AUTO_REVOKE_ABUSE=1
# Laufzeiten: Ticket 10 min, Kurzzeit-Zertifikate höchstens 10 min
KEYLEASH_TTL=600
KEYLEASH_SHORTCERT_MAX=600
# Kurzlebige ASP.NET-Machine-Keys für SharePoint/IIS-Farmen (Windows-Agent, windows/README.md)
#KEYLEASH_MK_FARMS=$ETC/mk-farms.json
# Fremder Machine Key in einer web.config: 1 = kein Ticket mehr (sonst nur Alarm)
#KEYLEASH_MK_STRICT=1
# SIEM-Rückkanal (optional): SIEM darf zugeordnete Identitäten sperren, nie freigeben
#KEYLEASH_SIEM_PUB=$ETC/siem_pub.pem
#KEYLEASH_SIEM_MAP=$ETC/siem-map.json
#KEYLEASH_SIEM_CIDRS=
# Always Encrypted auf Rechnern ohne TPM (windows/sqlae/README.md): Öffnen eines Spaltenschlüssels je System
# und Stunde höchstens so oft (Treiber-Zwischenspeicher KEYLEASH_AE_CACHE_S auf dem Client entlastet)
#KEYLEASH_REMOTE_DECRYPT_LIMIT=120
# Code-Prüfung (Wächter, keyleash-admin code-register): Bericht höchstens so alt; 1 = bei Änderung sperren
#KEYLEASH_CODE_MAX_AGE=60
#KEYLEASH_CODE_STRICT=0
# Keine Freigabepflicht für Signaturzwecke im Grundbetrieb
KEYLEASH_APPROVAL=
# NetHSM (empfohlen): python3 $OPT/tools/nethsm-setup.py pin --url https://NETHSM:8443, dann import --url …
# (legt die Operatoren klcore für diesen Server und klremote für den Signaturdienst an)
#KEYLEASH_KEYSTORE=nethsm
# Sicherung (keyleash-backup): genau einen Empfänger eintragen
KEYLEASH_BACKUP_DIR=/var/backups/keyleash
KEYLEASH_BACKUP_KEEP=14
#KEYLEASH_BACKUP_AGE_RECIPIENT=age1...
#KEYLEASH_BACKUP_GPG_RECIPIENT=
EOF
  ok "$(t 'neu angelegt, Aufnahme-Token zufällig' 'created, random enrolment token')"
else ok "$(t 'vorhanden, unverändert' 'present, unchanged')"; fi
chown root:"$USR" "$ETC/keyleash.env"; chmod 640 "$ETC/keyleash.env"
grep -q '^KEYLEASH_REMOTESIGN_SOCKET=' "$ETC/keyleash.env" || cat >> "$ETC/keyleash.env" <<EOT
# Signaturdienst für Systeme ohne TPM: eigener Prozess (keyleash-remotesign.service)
KEYLEASH_REMOTESIGN_SOCKET=/run/keyleash-remotesign/remotesign.sock
KEYLEASH_REMOTESIGN_ENV=$SETC/remotesign.env
KEYLEASH_REMOTESIGN_STATE=$SVAR
EOT

step "$(t 'Einstellungen des Signaturdienstes' 'Signing service settings') ($SETC/remotesign.env)"
if [ ! -f "$SETC/remotesign.env" ]; then
  cat > "$SETC/remotesign.env" <<EOT
# keyleash-remotesign (Signaturdienst für Systeme ohne TPM). Nach Änderungen: systemctl restart keyleash-remotesign
# NetHSM-Einträge schreibt tools/nethsm-setup.py (pin, import, rbac): Operator klremote, nicht klcore.
KEYLEASH_LANG=$LANGSEL
KEYLEASH_REMOTESIGN_SOCKET=/run/keyleash-remotesign/remotesign.sock
KEYLEASH_REMOTESIGN_STATE=$SVAR
# Prozess, der signieren lassen und sperren darf (der Autorisierungsserver). Aufheben nur root.
KEYLEASH_REMOTESIGN_CLIENT_USER=$USR
# Eigene Mengengrenze, unabhängig vom Server: höchstens so viele Signaturen je System und Zweck im Fenster
KEYLEASH_REMOTESIGN_LIMIT=10
KEYLEASH_REMOTESIGN_WINDOW=3600
EOT
  ok "$(t 'neu angelegt' 'created')"
else ok "$(t 'vorhanden, unverändert' 'present, unchanged')"; fi
chown root:"$SUSR" "$SETC/remotesign.env"; chmod 640 "$SETC/remotesign.env"

step "$(t 'Dienste' 'Services')"
cat > /etc/systemd/system/keyleash-server.service <<EOF
[Unit]
Description=keyleash authorisation server
After=network-online.target
Wants=network-online.target

[Service]
User=$USR
Group=$USR
Environment=KEYLEASH_ENV=$ETC/keyleash.env
ExecStart=/usr/bin/python3 -I $OPT/server/authz_server.py
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$VAR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/keyleash-remotesign.service <<EOF
[Unit]
Description=keyleash signing service (systems without a TPM)
Before=keyleash-server.service

[Service]
User=$SUSR
Group=$SUSR
Environment=KEYLEASH_ENV=$SETC/remotesign.env
ExecStart=/usr/bin/python3 -I $OPT/server/remote_signer.py
Restart=on-failure
RestartSec=3
RuntimeDirectory=keyleash-remotesign
RuntimeDirectoryMode=0750
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$SVAR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/keyleash-backup.service <<EOF
[Unit]
Description=keyleash encrypted backup
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/keyleash-backup
EOF
cat > /etc/systemd/system/keyleash-backup.timer <<EOF
[Unit]
Description=keyleash daily backup
[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
EOF
if have_systemd; then
  systemctl daemon-reload
  systemctl enable --now keyleash-remotesign >/dev/null 2>&1
  systemctl enable keyleash-server >/dev/null 2>&1
  systemctl restart keyleash-server   # neue Gruppe (Zugang zum Socket) wirkt erst nach Neustart
  systemctl enable --now keyleash-backup.timer >/dev/null 2>&1
  sleep 2; systemctl is-active -q keyleash-remotesign && ok "keyleash-remotesign $(t 'läuft' 'running')" \
    || die "$(t 'Signaturdienst startet nicht' 'signing service does not start'): journalctl -u keyleash-remotesign"
  systemctl is-active -q keyleash-server && ok "keyleash-server $(t 'läuft' 'running')" \
    || die "$(t 'Dienst startet nicht' 'service does not start'): journalctl -u keyleash-server"
else
  warn "$(t 'kein systemd: Dienst von Hand starten' 'no systemd: start the service by hand'):"
  echo "    sudo -u $SUSR env KEYLEASH_ENV=$SETC/remotesign.env python3 -I $OPT/server/remote_signer.py"
  echo "    sudo -u $USR env KEYLEASH_ENV=$ETC/keyleash.env python3 -I $OPT/server/authz_server.py"
fi

cat <<EOF

$(t 'Fertig. Für jede WordPress-Maschine braucht deren Administration:' 'Done. For each WordPress machine its administrators need:')
  1. $(t 'Server-Adresse' 'server address'):   https://$NAME:${LISTEN##*:}
  2. $(t 'Zertifikat zum Pinnen' 'certificate to pin'): $ETC/tls/server.pem
     SHA-256 $FP
  3. $(t 'Aufnahme-Token' 'enrolment token'):   $(t 'steht in' 'is in') $ETC/keyleash.env (KEYLEASH_ENROLL_TOKEN) – $(t 'vertraulich übergeben' 'hand over confidentially')
$(t 'Danach Anträge prüfen und freigeben:' 'Then review and approve requests:') keyleash-admin enroll-list
$(t 'Noch offen:' 'Still to do:') $(t 'Sicherungsempfänger in keyleash.env eintragen; NetHSM anbinden (empfohlen).' 'set a backup recipient in keyleash.env; connect a NetHSM (recommended).')
EOF
