#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Bestehenden WordPress-Server auf eine Maschinenidentität umstellen (als root, auf dem WordPress-Server).
# Convert an existing WordPress server to a machine identity (as root, on the WordPress server).
#
#   wp-keyleash.sh check   [--wp DIR] [--wp-config DATEI]   Bestandsaufnahme, ändert nichts (DATEI: z. B. /etc/wordpress/config-HOST.php)
#   wp-keyleash.sh install --server URL --server-cert FILE --token TOKEN [--host-id ID] [--wp DIR]
#                          [--web-user USER] [--yes]        Agent einrichten und Aufnahme beantragen
#   wp-keyleash.sh enroll                                   Aufnahme erneut versuchen (nach Freigabe)
#   wp-keyleash.sh observe [--client-host IP] [--db-ready]  Phase 1: Zertifikat zuerst, Passwort als Ersatz
#   wp-keyleash.sh enforce [--yes]                          Phase 2: nur noch Zertifikat, Passwortkonto gesperrt
#   wp-keyleash.sh breakglass on|off                        Notzugang per Passwort (wird gemeldet)
#   wp-keyleash.sh rollback                                 alles zurück auf den Zustand vor keyleash
#   wp-keyleash.sh status
#
# Ablauf / sequence: check → install → (Freigabe auf dem Server) → enroll → observe → … → enforce
# Datenbank lokal: alles automatisch. Datenbank auf eigenem Server: observe erzeugt ein Paket mit
# deploy/db-prepare.sh und dem genauen Befehl; nach dem Lauf dort: observe --db-ready.
set -uo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$PATH:/usr/sbin:/sbin"
OPT=/opt/keyleash ETC=/etc/keyleash VAR=/var/lib/keyleash-agent AUSR=keyleash-agent KGRP=keyleash-wp
CONF=$ETC/wp.conf AENV=$ETC/agent.env TLSDIR=$VAR/wpdb CERTNAME=wpdb RUN=/run/keyleash
CMD=${1:-help}; shift || true
WP="" CFG="" SERVER="" SCERT="" TOKEN="" HOSTID="" WEBUSER="" YES=0 CLIENT_HOST="" DBREADY=0 BG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --wp) WP=$2; shift 2 ;; --wp-config) CFG=$2; shift 2 ;; --server) SERVER=$2; shift 2 ;; --server-cert) SCERT=$2; shift 2 ;;
    --token) TOKEN=$2; shift 2 ;; --host-id) HOSTID=$2; shift 2 ;; --web-user) WEBUSER=$2; shift 2 ;;
    --client-host) CLIENT_HOST=$2; shift 2 ;; --db-ready) DBREADY=1; shift ;; --yes|-y) YES=1; shift ;;
    on|off) BG=$1; shift ;;
    *) echo "unbekannt / unknown: $1"; exit 2 ;;
  esac
done
cv() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | tail -1; }
LANGSEL=${KEYLEASH_LANG:-$(cv LANG)}; LANGSEL=${LANGSEL:-de}; export KEYLEASH_LANG=$LANGSEL
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
step() { echo; echo "▶ $*"; }
ok()   { echo "  ✔ $*"; }
warn() { echo "  ! $*"; }
die()  { echo "  ✘ $*" >&2; exit 1; }
have_systemd() { [ -d /run/systemd/system ]; }
confirm() { [ $YES = 1 ] && return 0; local a; read -r -p "  $1 [j/N] " a; [[ "$a" =~ ^[jJyY] ]]; }
setconf() { touch "$CONF"; chmod 600 "$CONF"; sed -i "/^$1=/d" "$CONF"; printf '%s=%s\n' "$1" "$2" >> "$CONF"; }
as_agent() { runuser -u "$AUSR" -- env KEYLEASH_ENV="$AENV" "$@"; }
alog() { logger -p auth.warning -t keyleash-wp "$*" 2>/dev/null || true; }
[ "$(id -u)" = 0 ] || [ "$CMD" = help ] || die "$(t 'als root ausführen (sudo)' 'run as root (sudo)')"

# ------------------------------------------------------------- WordPress ----
find_wp() {
  [ -n "$WP" ] || WP=$(cv WP)
  if [ -z "$WP" ]; then
    local c; c=$(find /var/www /srv /usr/share/wordpress -maxdepth 4 -name wp-config.php 2>/dev/null | head -2)
    [ "$(printf '%s\n' "$c" | sed '/^$/d' | wc -l)" = 1 ] || die "$(t 'WordPress nicht eindeutig gefunden, bitte --wp DIR angeben' 'WordPress not found unambiguously, please pass --wp DIR')"
    WP=$(dirname "$c")
  fi
  WP=${WP%/}; [ -f "$WP/wp-config.php" ] || die "$(t 'keine wp-config.php in' 'no wp-config.php in') $WP"
  # Wo stehen die DB-Zugangsdaten? Debian/Ubuntu-Paket „wordpress“: /etc/wordpress/config-HOST.php
  [ -n "$CFG" ] || CFG=$(cv CFG)
  if [ -z "$CFG" ]; then
    if grep -q 'debian_server' "$WP/wp-config.php"; then
      local c; c=$(for f in /etc/wordpress/config-*.php; do [ -e "$f" ] && readlink -f "$f"; done | sort -u)   # Links zählen einmal
      [ "$(printf '%s\n' "$c" | sed '/^$/d' | wc -l)" = 1 ] \
        || die "$(t 'Debian-Paket: mehrere oder keine /etc/wordpress/config-*.php – bitte --wp-config DATEI angeben' 'Debian package: several or no /etc/wordpress/config-*.php – please pass --wp-config FILE'): $(echo $c)"
      CFG=$c
    else CFG=$WP/wp-config.php; fi
  fi
  [ -f "$CFG" ] || die "$(t 'Konfiguration nicht gefunden' 'configuration not found'): $CFG"
  CONTENT=$(sed -n "s/^[[:space:]]*define([[:space:]]*['\"]WP_CONTENT_DIR['\"][[:space:]]*,[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$CFG" | head -1)
  if [ -z "$CONTENT" ]; then
    if grep -q 'debian_server' "$WP/wp-config.php"; then CONTENT=/var/lib/wordpress/wp-content; else CONTENT=$WP/wp-content; fi
  fi
  BACKUP=$ETC/backup/$(echo "$CFG" | tr '/' '_').keyleash-orig
}
# DB_* aus wp-config.php lesen (nur einfache define()-Zeilen; getenv() u. Ä. werden abgelehnt)
read_wpconfig() {
  eval "$(python3 - "$CFG" <<'PY'
import re, shlex, sys
s = open(sys.argv[1]).read()
out = {}
for k in ("DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST"):
    m = re.search(r"define\(\s*['\"]%s['\"]\s*,\s*(['\"])(.*?)(?<!\\)\1\s*\)" % k, s)
    out[k] = m.group(2).replace("\\'", "'") if m else "__MISSING__"
m = re.search(r"define\(\s*'KEYLEASH_MODE'\s*,\s*'(\w+)'", s)
out["KL_MODE"] = m.group(1) if m else ""
for k, v in out.items():
    print(f"WPC_{k}={shlex.quote(v)}")
PY
)"
  for v in WPC_DB_NAME WPC_DB_USER WPC_DB_HOST; do
    [ "${!v}" != __MISSING__ ] || die "$(t 'wp-config.php: Wert nicht lesbar (nur einfache define-Zeilen werden unterstützt)' 'wp-config.php: value not readable (only plain define lines are supported)'): ${v#WPC_}"
  done
}
db_hostonly() { local h=$WPC_DB_HOST; h=${h%%:*}; h=${h#[}; echo "${h%]}"; }
db_is_local() { case "$(db_hostonly)" in localhost|127.*|::1|"") return 0 ;; *) return 1 ;; esac; }
detect_web_user() {
  [ -n "$WEBUSER" ] || WEBUSER=$(cv WEBUSER)
  [ -n "$WEBUSER" ] || WEBUSER=$(ps -eo user=,comm= 2>/dev/null | awk '$1!="root" && $2 ~ /^(php-fpm|php-fpm[0-9.]*|apache2|httpd|lsphp|nginx)/ {print $1; exit}')
  [ -n "$WEBUSER" ] || { id www-data >/dev/null 2>&1 && WEBUSER=www-data; }
  [ -n "$WEBUSER" ] || { id apache >/dev/null 2>&1 && WEBUSER=apache; }
  [ -n "$WEBUSER" ] || die "$(t 'Benutzer des Webservers nicht erkannt, bitte --web-user angeben' 'web server user not detected, please pass --web-user')"
}
restart_web() {
  local u
  if have_systemd; then
    for u in $(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -E '^(php[0-9.]*-fpm|php-fpm|apache2|httpd|lsws)\.service$'); do
      systemctl restart "$u" && ok "$(t 'neu gestartet' 'restarted'): $u"
    done
  elif command -v apachectl >/dev/null && pgrep -x apache2 >/dev/null; then apachectl -k restart && ok "apache2 $(t 'neu gestartet' 'restarted')"
  else warn "$(t 'Webserver bitte selbst neu starten (neue Gruppe' 'please restart the web server yourself (new group') $KGRP)"; fi
}

reload_web() {   # PHP-Opcache leeren, damit eine geänderte wp-config.php sofort gilt
  local u n=0
  if have_systemd; then
    for u in $(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -E '^(php[0-9.]*-fpm|php-fpm|apache2|httpd|lsws)\.service$'); do
      systemctl reload "$u" 2>/dev/null || systemctl restart "$u"; n=$((n+1))
    done
  elif command -v apachectl >/dev/null && pgrep -x apache2 >/dev/null; then apachectl -k graceful 2>/dev/null; n=1; sleep 1
  fi
  [ $n -gt 0 ] || warn "$(t 'Webserver/PHP-FPM bitte neu laden, damit die Änderung sofort gilt (Opcache)' 'please reload the web server/PHP-FPM so the change applies immediately (opcache)')"
}

# ---------------------------------------------------------------- Dienste ----
svc_write() {   # svc_write NAME BESCHREIBUNG GRUPPEN ARGS…
  local name=$1 desc=$2 groups=$3; shift 3
  cat > "/etc/systemd/system/$name.service" <<EOF
[Unit]
Description=$desc
After=network-online.target
Wants=network-online.target

[Service]
User=$AUSR
Group=$AUSR
SupplementaryGroups=$groups
Environment=KEYLEASH_ENV=$AENV
ExecStart=/usr/bin/python3 -I $OPT/agent/agent.py $*
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$VAR
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
}
svc_start() {   # svc_start NAME ARGS…   (systemd oder, ohne systemd, Hintergrundprozess für Tests)
  local name=$1; shift
  if have_systemd; then systemctl daemon-reload; systemctl enable --now "$name" >/dev/null 2>&1; systemctl restart "$name"
  else
    mkdir -p "$RUN"; [ -f "$RUN/$name.pid" ] && kill "$(cat "$RUN/$name.pid")" 2>/dev/null
    runuser -u "$AUSR" -- env KEYLEASH_ENV="$AENV" nohup python3 -I "$OPT/agent/agent.py" "$@" >> "$VAR/$name.log" 2>&1 &
    echo $! > "$RUN/$name.pid"
  fi
}
svc_stop() {
  if have_systemd; then systemctl disable --now "$1" >/dev/null 2>&1 || true
  else [ -f "$RUN/$1.pid" ] && kill "$(cat "$RUN/$1.pid")" 2>/dev/null; rm -f "$RUN/$1.pid"; fi
}
svc_active() { if have_systemd; then systemctl is-active -q "$1"; else [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; fi; }

# ---------------------------------------------------------- wp-config.php ----
wpc_edit() {   # wpc_edit MODE [PASSWORT|-]   (- = Passwort unverändert lassen)
  python3 - "$CFG" "$1" "${2--}" "$(cv NEWUSER)" "$TLSDIR" "$(cv DB_SERVER_CA)" <<'PY'
import re, sys
path, mode, pw, user, tls, sca = sys.argv[1:7]
s = open(path).read()
s = re.sub(r"\n?// >>> keyleash.*?// <<< keyleash\n", "\n", s, flags=re.S)
if mode != "remove":
    lines = ["// >>> keyleash (deploy/wp-keyleash.sh) – nicht von Hand ändern / do not edit by hand",
             f"define( 'KEYLEASH_MODE', '{mode}' );",
             f"define( 'KEYLEASH_DB_USER', '{user}' );",
             f"define( 'KEYLEASH_DB_TLS_DIR', '{tls}' );"]
    if sca:
        lines.append(f"define( 'KEYLEASH_DB_SERVER_CA', '{sca}' );")
    lines.append("// <<< keyleash\n")
    block = "\n".join(lines)
    anchor = re.search(r"/\*\s*That's all, stop editing!.*?\*/|require_once\s*\(?\s*ABSPATH", s)
    if anchor:
        s = s[:anchor.start()] + block + s[anchor.start():]
    else:   # z. B. /etc/wordpress/config-HOST.php (Debian): ans Ende, vor ein schließendes ?>
        s = re.sub(r"\?>\s*$", "", s.rstrip()) + "\n" + block
if pw != "-":
    esc = pw.replace("\\", "\\\\").replace("'", "\\'")
    s, n = re.subn(r"(define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*)(['\"]).*?(?<!\\)\2(\s*\))",
                   lambda m: m.group(1) + "'" + esc + "'" + m.group(3), s, count=1)
    if n != 1:
        sys.exit("DB_PASSWORD")
import os
os.umask(0o077)   # die Zwischendatei darf der Webserver nie lesen (sie liegt im Webverzeichnis)
tmp = path + ".keyleash-tmp"
open(tmp, "w").write(s)
PY
  [ $? = 0 ] || die "$(t 'wp-config.php nicht änderbar' 'cannot edit wp-config.php')"
  chown --reference="$CFG" "$CFG.keyleash-tmp"; chmod --reference="$CFG" "$CFG.keyleash-tmp"
  php -l "$CFG.keyleash-tmp" >/dev/null 2>&1 || { rm -f "$CFG.keyleash-tmp"; die "$(t 'wp-config.php wäre fehlerhaft – nichts geändert' 'wp-config.php would be invalid – nothing changed')"; }
  mv "$CFG.keyleash-tmp" "$CFG"
  reload_web
}

# ------------------------------------------------------------------ DB ------
dbprep() { KEYLEASH_LANG=$LANGSEL bash "$OPT/deploy/db-prepare.sh" "$@"; }
dbtest() {   # Anmeldung per Zertifikat als Webserver-Benutzer prüfen
  local ca; ca=$(cv DB_SERVER_CA)
  runuser -u "$(cv WEBUSER)" -- php "$OPT/deploy/wordpress/dbtest.php" "$TLSDIR" "$(cv NEWUSER)" "$WPC_DB_HOST" "$WPC_DB_NAME" $ca
}
subject_issuer() {
  python3 - "$TLSDIR/current/cert.pem" "$TLSDIR/current/ca.pem" <<'PY'
import sys
from cryptography import x509
def dn(n):
    m = {"commonName": "CN", "organizationalUnitName": "OU", "organizationName": "O", "countryName": "C"}
    return "".join("/%s=%s" % (m.get(a.oid._name, a.oid._name), a.value) for a in n)
c = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
ca = x509.load_pem_x509_certificate(open(sys.argv[2], "rb").read())
print(dn(c.subject)); print(dn(ca.subject))
PY
}

# ================================================================ Befehle ====
cmd_check() {
  find_wp; read_wpconfig; detect_web_user
  step "WordPress"
  ok "$WP ($(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$WP/wp-includes/version.php" 2>/dev/null))"
  ok "$(t 'Datenbank' 'database'): $WPC_DB_NAME @ $WPC_DB_HOST ($(db_is_local && t lokal local || t 'eigener Server' 'separate server')), $(t 'Konto' 'account') $WPC_DB_USER"
  ok "$(t 'Konfiguration' 'configuration'): $CFG   wp-content: $CONTENT"
  ok "$(t 'Webserver-Benutzer' 'web server user'): $WEBUSER"
  [ -n "$WPC_KL_MODE" ] && ok "keyleash $(t 'Betriebsart' 'mode'): $WPC_KL_MODE"
  if [ -f "$CONTENT/db.php" ] && ! grep -q 'keyleash_wpdb' "$CONTENT/db.php"; then
    warn "$(t 'wp-content/db.php gehört einem anderen Plugin (z. B. Cache). keyleash ersetzt es nicht automatisch.' 'wp-content/db.php belongs to another plugin (e.g. cache). keyleash will not replace it automatically.')"
  fi
  step "PHP"
  php -r 'exit(function_exists("mysqli_ssl_set")?0:1);' && ok "mysqli $(t 'mit TLS' 'with TLS')" || warn "$(t 'php-mysql fehlt' 'php-mysql missing')"
  local ob; ob=$(php -r 'echo ini_get("open_basedir");')
  [ -z "$ob" ] && ok "open_basedir $(t 'nicht gesetzt' 'not set')" || warn "open_basedir=$ob – $(t 'muss' 'must allow') $TLSDIR $(t 'erlauben (Webserver-Konfiguration)' '(web server configuration)')"
  step "TPM"
  if [ -c /dev/tpmrm0 ]; then ok "/dev/tpmrm0 ($(stat -c %G /dev/tpmrm0))"
  elif [ "${KEYLEASH_TPM:-}" = swtpm ]; then warn "$(t 'Software-TPM (nur Test)' 'software TPM (test only)')"
  else warn "$(t 'kein TPM – im BIOS aktivieren oder den Signaturdienst (NetHSM) nutzen' 'no TPM – enable it in the BIOS or use the signing service (NetHSM)')"; fi
  if [ -f "$AENV" ]; then
    step "keyleash"
    ok "Server: $(sed -n 's/^KEYLEASH_SERVER=//p' "$AENV")"
    [ -f "$VAR/agent/agent.json" ] && ok "$(t 'Maschine aufgenommen' 'machine enrolled')" || warn "$(t 'noch nicht aufgenommen' 'not enrolled yet')"
    for s in keyleash-agent keyleash-wpcert; do svc_active $s && ok "$s $(t 'läuft' 'running')" || warn "$s $(t 'läuft nicht' 'not running')"; done
  fi
}

cmd_install() {
  find_wp; read_wpconfig; detect_web_user
  [ -n "$SERVER" ] && [ -n "$SCERT" ] && [ -n "$TOKEN" ] || die "$(t 'nötig: --server URL --server-cert DATEI --token TOKEN' 'required: --server URL --server-cert FILE --token TOKEN')"
  [[ "$SERVER" == https://* ]] || die "$(t 'Server-Adresse muss mit https:// beginnen' 'server address must start with https://')"
  [ -f "$SCERT" ] || die "$(t 'Zertifikat nicht gefunden' 'certificate not found'): $SCERT"
  HOSTID=${HOSTID:-$(hostname -s)}
  step "$(t 'Server-Zertifikat prüfen' 'Verify server certificate')"
  echo "  SHA-256 $(openssl x509 -in "$SCERT" -noout -fingerprint -sha256 | cut -d= -f2)"
  confirm "$(t 'Stimmt der Fingerabdruck mit dem überein, den der Server bei der Einrichtung angezeigt hat?' 'Does the fingerprint match the one the server showed at setup?')" || die "$(t 'abgebrochen' 'aborted')"

  step "$(t 'Pakete' 'Packages')"
  local P="python3 python3-cryptography tpm2-tools openssl curl"
  if command -v apt-get >/dev/null; then dpkg -s $P >/dev/null 2>&1 || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $P >/dev/null || die apt; }
  elif command -v dnf >/dev/null; then rpm -q $P >/dev/null 2>&1 || dnf install -y -q $P >/dev/null || die dnf
  else die "$(t 'nur apt- oder dnf-Systeme' 'apt or dnf systems only')"; fi
  ok "$P"

  step "$(t 'Benutzer, Gruppen, Code' 'Users, groups, code')"
  getent group tss >/dev/null || groupadd --system tss
  if [ -c /dev/tpmrm0 ] && [ "$(stat -c %G /dev/tpmrm0)" != tss ]; then
    echo 'KERNEL=="tpmrm[0-9]*", TAG+="systemd", MODE="0660", GROUP="tss"' > /etc/udev/rules.d/60-keyleash-tpm.rules
    udevadm control --reload && udevadm trigger --name-match=tpmrm0; sleep 1
  fi
  id "$AUSR" >/dev/null 2>&1 || useradd --system --home-dir "$VAR" --shell /usr/sbin/nologin "$AUSR"
  getent group "$KGRP" >/dev/null || groupadd --system "$KGRP"
  usermod -aG "tss,$KGRP" "$AUSR"; usermod -aG "$KGRP" "$WEBUSER"
  ok "$AUSR ($(t 'Gruppen' 'groups') tss, $KGRP), $WEBUSER $(t 'in' 'in') $KGRP"
  mkdir -p "$OPT"
  ( cd "$SRC" && tar --exclude=./state --exclude=./dist --exclude=./keyleash.env --exclude='*.pyc' --exclude=__pycache__ -cf - . ) | tar -C "$OPT" -xf -
  chown -R root:root "$OPT"; chmod -R u=rwX,go=rX "$OPT"; find "$OPT" -type f \( -name '*.sh' -o -name '*.py' \) -exec chmod 755 {} +
  ok "$(t 'Code' 'code') → $OPT"
  mkdir -p "$ETC" "$VAR"; chmod 755 "$ETC"; chown "$AUSR:$AUSR" "$VAR"; chmod 711 "$VAR"
  install -m 644 "$SCERT" "$ETC/server.pem"
  cat > "$AENV" <<EOF
# keyleash-Agent auf dem WordPress-Server (deploy/wp-keyleash.sh)
KEYLEASH_LANG=$LANGSEL
KEYLEASH_SERVER=${SERVER%/}
KEYLEASH_SERVER_CA=$ETC/server.pem
KEYLEASH_ENROLL_TOKEN=$TOKEN
KEYLEASH_HOST_ID=$HOSTID
KEYLEASH_STATE=$VAR
KEYLEASH_TPM=${KEYLEASH_TPM:-hw}
KEYLEASH_SHORTCERT_LIFETIME=${KEYLEASH_SHORTCERT_LIFETIME:-300}
EOF
  [ -n "${KEYLEASH_TCTI:-}" ] && echo "KEYLEASH_TCTI=$KEYLEASH_TCTI" >> "$AENV"
  [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ "${KEYLEASH_TPM:-hw}" = swtpm ] && echo "DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS" >> "$AENV"
  chown root:"$AUSR" "$AENV"; chmod 640 "$AENV"
  setconf WP "$WP"; setconf CFG "$CFG"; setconf WEBUSER "$WEBUSER"; setconf HOSTID "$HOSTID"; setconf LANG "$LANGSEL"
  ok "$AENV, $CONF"
  as_agent python3 -I "$OPT/agent/agent.py" status >/dev/null 2>&1 || true
  cmd_enroll
}

cmd_enroll() {
  [ -f "$AENV" ] || die "$(t 'zuerst install' 'run install first')"
  step "$(t 'Aufnahme beim keyleash-Server' 'Enrolment with the keyleash server')"
  if [ ! -f "$VAR/agent/agent.json" ]; then
    as_agent python3 -I "$OPT/agent/agent.py" enroll; local rc=$?
    if [ $rc = 3 ]; then
      echo; warn "$(t 'Wartet auf Freigabe. Danach hier:' 'Awaiting approval. Afterwards, here:') bash $OPT/deploy/wp-keyleash.sh enroll"; exit 3
    fi
    [ $rc = 0 ] || die "enroll"
  fi
  as_agent python3 -I "$OPT/agent/agent.py" renew >/dev/null || die "$(t 'kein Ticket – Server erreichbar? Netz in KEYLEASH_ALLOWED_CIDRS?' 'no ticket – server reachable? network in KEYLEASH_ALLOWED_CIDRS?')"
  ok "$(t 'aufgenommen, Ticket erhalten' 'enrolled, ticket received')"
  have_systemd && svc_write keyleash-agent "keyleash agent (ticket renewal)" "tss" loop
  svc_start keyleash-agent loop
  ok "keyleash-agent $(t 'läuft (erneuert Tickets laufend)' 'running (renews tickets continuously)')"
  echo; echo "  $(t 'Weiter mit' 'Next'): bash $OPT/deploy/wp-keyleash.sh observe"
}

cmd_observe() {
  find_wp; read_wpconfig
  [ -f "$VAR/agent/agent.json" ] || die "$(t 'Maschine noch nicht aufgenommen (install/enroll)' 'machine not enrolled yet (install/enroll)')"
  [ "$WPC_DB_PASSWORD" != "" ] || [ "$WPC_KL_MODE" = observe ] || die "$(t 'DB_PASSWORD ist leer – Passwort-Ersatz in der Einführungsphase nicht möglich' 'DB_PASSWORD is empty – password fallback during rollout not possible')"
  local new="kl_${WPC_DB_USER}"; new=${new:0:32}
  setconf NEWUSER "$new"; setconf OLDUSER "$WPC_DB_USER"; setconf DB_HOST "$WPC_DB_HOST"

  step "$(t 'Kurzzeit-Zertifikate für die Datenbank' 'Short-lived certificates for the database')"
  have_systemd && svc_write keyleash-wpcert "keyleash short-lived DB certificates for WordPress" "tss $KGRP" \
    shortcert "$CERTNAME" --dir "$TLSDIR" --loop --group "$KGRP"
  svc_active keyleash-wpcert || svc_start keyleash-wpcert shortcert "$CERTNAME" --dir "$TLSDIR" --loop --group "$KGRP"
  for _ in $(seq 30); do [ -f "$TLSDIR/current/cert.pem" ] && break; sleep 1; done
  [ -f "$TLSDIR/current/cert.pem" ] || die "$(t 'kein Zertifikat – Log' 'no certificate – log'): journalctl -u keyleash-wpcert / $VAR/keyleash-wpcert.log"
  local subj iss; { read -r subj; read -r iss; } < <(subject_issuer)
  ok "$(t 'Zertifikat' 'certificate'): $subj ($(t 'Aussteller' 'issuer') $iss)"
  restart_web

  step "$(t 'Datenbank' 'Database')"
  if db_is_local; then
    dbprep prepare --ca "$TLSDIR/current/ca.pem" --db "$WPC_DB_NAME" --old-user "$WPC_DB_USER" --new-user "$new" \
      --subject "$subj" --issuer "$iss" --client-host "127.0.0.1,localhost" | grep -v '^SERVER_CERT=' || die "db-prepare"
    setconf DB_LOCAL 1; setconf DB_SERVER_CA ""
  elif [ $DBREADY = 0 ]; then
    local dbh ip b=/root/keyleash-db-paket
    dbh=$(db_hostonly)
    ip=${CLIENT_HOST:-$(ip -4 route get "$(getent ahostsv4 "$dbh" | awk 'NR==1{print $1}')" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
    [ -n "$ip" ] || die "$(t 'eigene Adresse aus Sicht der Datenbank unbekannt, bitte --client-host IP' 'own address as seen by the database unknown, please pass --client-host IP')"
    mkdir -p "$b"; chmod 700 "$b"
    cp "$OPT/deploy/db-prepare.sh" "$b/"; cp "$TLSDIR/current/ca.pem" "$b/keyleash-ca.pem"
    cat > "$b/ausfuehren.sh" <<EOF
#!/usr/bin/env bash
# Auf dem Datenbankserver $dbh als root ausführen / run on database server $dbh as root
cd "\$(dirname "\$0")" && bash db-prepare.sh prepare --ca keyleash-ca.pem --db '$WPC_DB_NAME' --old-user '$WPC_DB_USER' \\
  --new-user '$new' --subject '$subj' --issuer '$iss' --client-host '$ip' --server-name '$dbh' --lang $LANGSEL
EOF
    chmod 700 "$b/ausfuehren.sh"; setconf DB_LOCAL 0
    echo
    echo "  $(t 'Die Datenbank läuft auf' 'The database runs on') $dbh. $(t 'Dort einmal als root:' 'Run once there as root:')"
    echo "    scp -r $b root@$dbh:   &&   ssh root@$dbh bash keyleash-db-paket/ausfuehren.sh"
    echo "  $(t 'Dann das Serverzertifikat der Datenbank hierher holen (für die Prüfung der Gegenstelle):' 'Then fetch the database server certificate here (to verify the peer):')"
    echo "    scp root@$dbh:PFAD $ETC/db-server.pem      ($(t 'PFAD steht dort am Ende als' 'PATH is shown there at the end as') SERVER_CERT=…)"
    echo "  $(t 'und fortsetzen mit' 'and continue with'): bash $OPT/deploy/wp-keyleash.sh observe --db-ready"
    exit 0
  else
    if [ -f "$ETC/db-server.pem" ]; then setconf DB_SERVER_CA "$ETC/db-server.pem"; ok "$(t 'DB-Serverzertifikat wird geprüft' 'DB server certificate will be verified')"
    else setconf DB_SERVER_CA ""; warn "$(t "$ETC/db-server.pem fehlt – Gegenstelle wird nicht geprüft" "$ETC/db-server.pem missing – peer not verified")"; fi
  fi
  local r; r=$(dbtest) || die "$(t 'Anmeldung per Zertifikat schlägt fehl' 'certificate sign-in fails'): $r"
  ok "$(t 'Anmeldung per Zertifikat als' 'certificate sign-in as') $(cv WEBUSER): $r"

  step "WordPress ($(t 'Betriebsart' 'mode') observe)"
  # Sicherung außerhalb des Webverzeichnisses: eine .orig-Datei dort würde der Webserver als Text ausliefern
  mkdir -p "$ETC/backup"; chmod 700 "$ETC/backup"
  [ -f "$BACKUP" ] || { cp -p "$CFG" "$BACKUP"; chmod 600 "$BACKUP"; setconf CFG_OWNER "$(stat -c '%U:%G' "$CFG")"; setconf CFG_MODE "$(stat -c '%a' "$CFG")"; }
  if [ -f "$CONTENT/db.php" ] && ! grep -q 'keyleash_wpdb' "$CONTENT/db.php"; then
    die "$(t 'wp-content/db.php gehört einem anderen Plugin – bitte zuerst klären' 'wp-content/db.php belongs to another plugin – please resolve first')"
  fi
  install -m 644 "$OPT/deploy/wordpress/db.php" "$CONTENT/db.php"
  wpc_edit observe
  setconf MODE observe
  ok "$(t 'db.php installiert' 'db.php installed') ($CONTENT), $(t 'Konfiguration ergänzt' 'configuration extended'): $CFG"
  ok "$(t 'Sicherung' 'backup'): $BACKUP"
  alog "mode=observe host=$(cv HOSTID)"
  cat <<EOF

  $(t 'Einführungsphase läuft. WordPress nutzt das Zertifikat; fällt es aus, meldet sich WordPress' 'Rollout phase active. WordPress uses the certificate; if it fails, WordPress signs in')
  $(t 'mit dem bisherigen Passwort an und schreibt' 'with the existing password and logs') "db_fallback_login" $(t 'nach syslog (keyleash-wp).' 'to syslog (keyleash-wp).')
  $(t 'Prüfen' 'Check'): journalctl -t keyleash-wp   $(t 'oder' 'or')   grep keyleash-wp /var/log/auth.log
  $(t 'Wenn einige Tage keine Ersatzanmeldung auftaucht' 'When no fallback appears for a few days'): bash $OPT/deploy/wp-keyleash.sh enforce
EOF
}

cmd_enforce() {
  find_wp; read_wpconfig
  [ "$(cv MODE)" = observe ] || [ "$(cv MODE)" = breakglass ] || die "$(t 'zuerst observe' 'run observe first')"
  step "$(t 'Vorprüfung' 'Pre-check')"
  local r; r=$(dbtest) || die "$(t 'Anmeldung per Zertifikat schlägt fehl – enforce abgebrochen' 'certificate sign-in fails – enforce aborted'): $r"
  ok "$r"
  local fb; fb=$( (journalctl -t keyleash-wp --since "-7 days" 2>/dev/null; grep -h keyleash-wp /var/log/auth.log /var/log/secure 2>/dev/null) | grep -c db_fallback_login)
  [ "${fb:-0}" = 0 ] && ok "$(t 'keine Ersatzanmeldungen gefunden' 'no fallback sign-ins found')" \
    || { warn "$(t "$fb Ersatzanmeldung(en) in den Protokollen" "$fb fallback sign-in(s) in the logs")"; confirm "$(t 'Trotzdem umstellen?' 'Switch anyway?')" || exit 1; }
  echo
  warn "$(t 'Danach steht das Datenbank-Passwort nirgends mehr auf diesem Server, und das Passwortkonto ist gesperrt.' 'Afterwards the database password is no longer stored on this server and the password account is locked.')"
  warn "$(t 'Für den Notzugang (breakglass) braucht ihr das Passwort – ist es offline/im Passwortmanager hinterlegt?' 'For emergency access (breakglass) you need the password – is it stored offline / in a password manager?')"
  confirm "$(t 'Passwort ist sicher hinterlegt, umstellen' 'password is stored safely, switch')" || exit 1

  step "$(t 'Umstellen auf' 'Switching to') enforce"
  wpc_edit enforce ""
  python3 - "$BACKUP" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = re.sub(r"(define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*)(['\"]).*?(?<!\\)\2", r"\1''", s, count=1)
open(p, "w").write(s)
PY
  ok "$(t 'Passwort aus wp-config.php und der Sicherung entfernt' 'password removed from wp-config.php and its backup')"
  if [ "$(cv DB_LOCAL)" = 1 ]; then dbprep lock-old --old-user "$(cv OLDUSER)"
  else warn "$(t 'Auf dem Datenbankserver das Passwortkonto sperren' 'Lock the password account on the database server'):  bash db-prepare.sh lock-old --old-user '$(cv OLDUSER)'"; fi
  setconf MODE enforce; alog "mode=enforce host=$(cv HOSTID)"
  ok "$(t 'WordPress erreicht die Datenbank nur noch mit gültigem keyleash-Zertifikat' 'WordPress reaches the database only with a valid keyleash certificate')"
  echo "  $(t 'Sperre auf dem keyleash-Server' 'Revocation on the keyleash server'): keyleash-admin revoke $(cv HOSTID)   ($(t 'wirkt spätestens nach Ablauf des Zertifikats' 'takes effect at the latest when the certificate expires'), ≤ $(sed -n 's/^KEYLEASH_SHORTCERT_LIFETIME=//p' "$AENV") s)"
}

cmd_breakglass() {
  find_wp; read_wpconfig
  case "$BG" in
    on)
      echo "  $(t 'Notzugang: WordPress meldet sich mit Passwort an. Jede Verbindung wird gemeldet.' 'Emergency access: WordPress signs in with a password. Every connection is reported.')"
      local pw; read -r -s -p "  $(t 'Datenbank-Passwort für' 'database password for') $(cv OLDUSER): " pw; echo
      [ -n "$pw" ] || die "$(t 'leer' 'empty')"
      if [ "$(cv DB_LOCAL)" = 1 ]; then dbprep unlock-old --old-user "$(cv OLDUSER)"
      else warn "$(t 'Auf dem Datenbankserver entsperren' 'Unlock on the database server'):  bash db-prepare.sh unlock-old --old-user '$(cv OLDUSER)'"; fi
      wpc_edit breakglass "$pw"; setconf MODE breakglass
      logger -p auth.crit -t keyleash-wp "BREAKGLASS on host=$(cv HOSTID) by=${SUDO_USER:-root}" 2>/dev/null || true
      warn "$(t 'Notzugang AKTIV. Beenden mit' 'Emergency access ACTIVE. End it with'): bash $OPT/deploy/wp-keyleash.sh breakglass off" ;;
    off)
      local r; r=$(dbtest) || die "$(t 'Zertifikat funktioniert noch nicht – Notzugang bleibt aktiv' 'certificate does not work yet – emergency access stays active'): $r"
      wpc_edit enforce ""; setconf MODE enforce
      if [ "$(cv DB_LOCAL)" = 1 ]; then dbprep lock-old --old-user "$(cv OLDUSER)"
      else warn "$(t 'Auf dem Datenbankserver sperren' 'Lock on the database server'):  bash db-prepare.sh lock-old --old-user '$(cv OLDUSER)'"; fi
      logger -p auth.warning -t keyleash-wp "BREAKGLASS off host=$(cv HOSTID)" 2>/dev/null || true
      warn "$(t 'Passwort jetzt ändern – es stand während des Notzugangs auf dem Server.' 'Change the password now – it was on the server during emergency access.')"
      ok "$(t 'zurück auf' 'back to') enforce" ;;
    *) die "breakglass on|off" ;;
  esac
}

cmd_rollback() {
  find_wp
  [ -f "$BACKUP" ] || die "$(t 'keine Sicherung' 'no backup'): $BACKUP"
  confirm "$(t 'WordPress auf den Stand vor keyleash zurücksetzen?' 'Reset WordPress to its state before keyleash?')" || exit 1
  step "$(t 'Rückbau' 'Rollback')"
  local pw=""
  if grep -Eq "define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*''" "$BACKUP"; then
    read -r -s -p "  $(t 'Datenbank-Passwort für' 'database password for') $(cv OLDUSER): " pw; echo
  fi
  cp "$BACKUP" "$CFG"; chown "$(cv CFG_OWNER)" "$CFG"; chmod "$(cv CFG_MODE)" "$CFG"   # Rechte des Originals, nicht die der Sicherung
  if [ -n "$pw" ]; then wpc_edit remove "$pw"; else reload_web; fi
  grep -q 'keyleash_wpdb' "$CONTENT/db.php" 2>/dev/null && rm -f "$CONTENT/db.php"
  if [ "$(cv DB_LOCAL)" = 1 ]; then dbprep unlock-old --old-user "$(cv OLDUSER)"; dbprep remove --new-user "$(cv NEWUSER)"
  else warn "$(t 'Auf dem Datenbankserver' 'On the database server'):  bash db-prepare.sh unlock-old --old-user '$(cv OLDUSER)' && bash db-prepare.sh remove --new-user '$(cv NEWUSER)'"; fi
  svc_stop keyleash-wpcert
  rm -f "$BACKUP"; setconf MODE ""
  alog "mode=rollback host=$(cv HOSTID)"
  ok "$(t 'WordPress wie vorher; der Agent bleibt aufgenommen (entfernen: keyleash-admin forget auf dem Server)' 'WordPress as before; the agent stays enrolled (remove: keyleash-admin forget on the server)')"
}

cmd_status() {
  [ -f "$CONF" ] || die "$(t 'nicht eingerichtet' 'not set up')"
  echo "  WordPress: $(cv WP)   $(t 'Betriebsart' 'mode'): $(cv MODE)   DB: $(cv DB_HOST) ($( [ "$(cv DB_LOCAL)" = 1 ] && t lokal local || t extern remote))"
  for s in keyleash-agent keyleash-wpcert; do svc_active $s && ok "$s" || warn "$s $(t 'läuft nicht' 'not running')"; done
  [ -L "$TLSDIR/current" ] && ok "$(t 'Zertifikat gültig bis' 'certificate valid until'): $(openssl x509 -in "$TLSDIR/current/cert.pem" -noout -enddate | cut -d= -f2)"
  [ -f "$AENV" ] && as_agent python3 -I "$OPT/agent/agent.py" status 2>&1 | sed 's/^/  /' | tail -3
}

case "$CMD" in
  check) cmd_check ;; install) cmd_install ;; enroll) cmd_enroll ;; observe) cmd_observe ;;
  enforce) cmd_enforce ;; breakglass) cmd_breakglass ;; rollback) cmd_rollback ;; status) cmd_status ;;
  *) sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
