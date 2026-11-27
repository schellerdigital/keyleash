#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# NUR FÜR DIE VORFÜHRUNG: Die Datenbank der WordPress-VM für das Netz öffnen und die Konten für den
# Rechner des Angreifers (z. B. einen Mac) freigeben, damit wp-angriff-demo-mac.sh die erbeutete Beute
# übers Netz ausprobieren kann. Reversibel mit „aus“. Nicht für den Produktivbetrieb.
# FOR THE DEMO ONLY: open the WordPress VM's database to the network and grant the attacker's machine
# (e.g. a Mac) access, so wp-angriff-demo-mac.sh can try the loot over the network. Reversible with "aus".
#
#   sudo bash demo-netzwerk.sh ein --mac-ip IP [--mit-passwort] [--listen 0.0.0.0] [--ja]
#   sudo bash demo-netzwerk.sh aus
#   sudo bash demo-netzwerk.sh status
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
CONF=/etc/keyleash/wp.conf
cv() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | tail -1; }
LANGSEL=${KEYLEASH_LANG:-$(cv LANG)}; LANGSEL=${LANGSEL:-de}
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
if [ -t 1 ]; then R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' B=$'\e[1m' N=$'\e[0m'; else R= G= Y= B= N=; fi
ok()   { echo "  ${G}✔${N} $*"; }
warn() { echo "  ${Y}!${N} $*"; }
die()  { echo "  ${R}✘ $*${N}" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "$(t 'als root ausführen (sudo)' 'run as root (sudo)')"
[ -f "$CONF" ] || die "$(t 'keyleash ist auf dieser Maschine nicht eingerichtet' 'keyleash is not set up on this machine')"

CMD=${1:-help}; shift || true
MAC="" MITPW=0 LISTEN=0.0.0.0 YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --mac-ip) MAC=$2; shift 2 ;; --mit-passwort|--with-password) MITPW=1; shift ;;
    --listen) LISTEN=$2; shift 2 ;; --ja|--yes|-y) YES=1; shift ;;
    *) die "$(t 'unbekannt' 'unknown'): $1" ;;
  esac
done
if command -v mariadb >/dev/null; then SQLBIN=mariadb; else SQLBIN=mysql; fi
sql() { "$SQLBIN" --protocol=socket -u root "$@"; }
sql -N -e 'SELECT 1' >/dev/null 2>&1 || die "$(t 'keine Verbindung zur Datenbank als root' 'cannot connect to the database as root')"
q() { printf '%s' "$1" | sed "s/'/''/g"; }
CFG=$(cv CFG); NEWUSER=$(cv NEWUSER); OLDUSER=$(cv OLDUSER)
DROP=/etc/mysql/mariadb.conf.d/99-keyleash-demo.cnf
confirm() { [ $YES = 1 ] && return 0; local a; read -r -p "  $1 [j/N] " a; [[ "$a" =~ ^[jJyY] ]]; }

restart_db() {
  if [ -d /run/systemd/system ]; then
    for u in mariadb mysql mysqld; do systemctl list-unit-files "$u.service" >/dev/null 2>&1 && { systemctl restart "$u" 2>/dev/null || true; break; }; done
  else pkill -x mariadbd 2>/dev/null || pkill -x mysqld 2>/dev/null || true; sleep 2
       mkdir -p /run/mysqld && chown mysql: /run/mysqld; (nohup mysqld_safe --user=mysql >/dev/null 2>&1 &); fi
  for _ in $(seq 40); do sql -N -e 'SELECT 1' >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
set_bind() {   # set_bind ADRESSE  (leer = Drop-in entfernen → zurück auf Standard)
  local old=""; [ -f "$DROP" ] && old=$(cat "$DROP")
  if [ -z "$1" ]; then rm -f "$DROP"; else printf '# keyleash DEMO (deploy/demo-netzwerk.sh) – nur für die Vorführung\n[mysqld]\nbind-address = %s\n' "$1" > "$DROP"; fi
  if ! restart_db; then
    if [ -n "$old" ]; then printf '%s\n' "$old" > "$DROP"; else rm -f "$DROP"; fi
    restart_db || die "$(t 'Datenbank startet nicht mehr – sofort prüfen' 'database no longer starts – check immediately'): journalctl -u mariadb"
    die "$(t 'Datenbank wollte mit der Netz-Einstellung nicht starten – zurückgesetzt' 'database refused to start with the network setting – reverted')"
  fi
}
# REQUIRE-Klausel (SUBJECT/ISSUER) eines vorhandenen Kontos übernehmen
require_of() {   # require_of USER
  local h; h=$(sql -N -e "SELECT Host FROM mysql.user WHERE User='$(q "$1")' AND ssl_type='SPECIFIED' LIMIT 1")
  [ -n "$h" ] || h=$(sql -N -e "SELECT Host FROM mysql.user WHERE User='$(q "$1")' LIMIT 1")
  [ -n "$h" ] || return 1
  # REQUIRE … bis Zeilenende übernehmen (MariaDB: ISSUER … SUBJECT …; MySQL: SUBJECT … AND ISSUER …).
  # Dasselbe Serverformat wird zurückgespielt, daher passt die Syntax; nachlaufende Optionen abschneiden.
  sql -N -e "SHOW CREATE USER '$(q "$1")'@'$(q "$h")'" | grep -oiE "REQUIRE .*$" | head -1 | sed -E 's/ (IDENTIFIED|PASSWORD|WITH|ACCOUNT|DEFAULT) .*$//'
}
grant_like() {   # grant_like QUELLUSER ZIELUSER HOST  – Rechte des Quellkontos auf Ziel übertragen
  local src=$1 dst=$2 host=$3 sh line
  sh=$(sql -N -e "SELECT Host FROM mysql.user WHERE User='$(q "$src")' LIMIT 1")
  sql -N -e "SHOW GRANTS FOR '$(q "$src")'@'$(q "$sh")'" | while IFS= read -r line; do
    [[ "$line" == GRANT* ]] || continue
    [[ "$line" == "GRANT USAGE ON *.*"* ]] && continue
    line=$(printf '%s' "$line" | sed -E "s/ TO \`[^\`]+\`@\`[^\`]+\`/ TO '$(q "$dst")'@'$(q "$host")'/; s/ IDENTIFIED .*$//")
    sql -e "$line"
  done
}

case "$CMD" in
  ein|on)
    [ -n "$NEWUSER" ] || die "$(t 'noch kein Zertifikatskonto – zuerst observe' 'no certificate account yet – run observe first')"
    HOST=${MAC:-%}
    echo
    echo "${R}${B}  ⚠ $(t 'VORFÜHRUNGSMODUS' 'DEMO MODE')${N}"
    echo "  $(t 'Die Datenbank nimmt danach Verbindungen aus dem Netz an ' 'The database will accept network connections ') ($([ "$LISTEN" = 0.0.0.0 ] && t 'alle Adressen' 'all addresses' || echo "$LISTEN"))."
    echo "  $(t 'Konto' 'account') $NEWUSER $(t 'wird für' 'is granted for') ${HOST} $(t 'freigegeben' '')."
    [ "$HOST" = % ] && warn "$(t 'ohne --mac-ip gilt die Freigabe für JEDEN Rechner – nur in einem abgeschotteten Labornetz vertretbar' 'without --mac-ip the grant applies to ANY host – only acceptable on an isolated lab network')"
    [ $MITPW = 1 ] && echo "  $(t 'Außerdem das Passwortkonto' 'Also the password account') $OLDUSER ($(t 'für den Vorher-Vergleich' 'for the before/after contrast'))."
    confirm "$(t 'Jetzt für die Vorführung öffnen?' 'Open it for the demo now?')" || die "$(t 'abgebrochen' 'aborted')"

    REQ=$(require_of "$NEWUSER") || die "$(t 'REQUIRE-Klausel des Zertifikatskontos nicht gefunden' 'REQUIRE clause of the certificate account not found')"
    set_bind "$LISTEN"
    ok "bind-address = $LISTEN"
    sql -e "DROP USER IF EXISTS '$(q "$NEWUSER")'@'$(q "$HOST")'; CREATE USER '$(q "$NEWUSER")'@'$(q "$HOST")' $REQ"
    grant_like "$NEWUSER" "$NEWUSER" "$HOST"
    ok "$(t 'Zertifikatskonto freigegeben' 'certificate account granted'): $NEWUSER@'$HOST'  ($REQ)"
    if [ $MITPW = 1 ] && [ -n "$OLDUSER" ]; then
      PW=$(CK=DB_PASSWORD perl -0777 -ne 'print $2 if /define\(\s*["\x27]\Q$ENV{CK}\E["\x27]\s*,\s*(["\x27])(.*?)(?<!\\)\1\s*\)/s' "$CFG" 2>/dev/null)
      if [ -n "$PW" ]; then
        sql -e "DROP USER IF EXISTS '$(q "$OLDUSER")'@'$(q "$HOST")'; CREATE USER '$(q "$OLDUSER")'@'$(q "$HOST")' IDENTIFIED BY '$(q "$PW")'"
        grant_like "$OLDUSER" "$OLDUSER" "$HOST"
        ok "$(t 'Passwortkonto freigegeben' 'password account granted'): $OLDUSER@'$HOST'"
      else warn "$(t 'kein Passwort in der Konfiguration (schon enforce?) – Passwortkonto übersprungen' 'no password in the configuration (already enforce?) – password account skipped')"; fi
    fi
    command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && warn "$(t 'ufw ist aktiv – Port öffnen' 'ufw is active – open the port'): sudo ufw allow 3306/tcp"
    echo
    echo "  $(t 'Auf dem Mac' 'On the Mac'): bash wp-angriff-demo-mac.sh beobachten --host $(hostname -I 2>/dev/null | awk '{print $1}')"
    echo "  ${Y}$(t 'Nach der Vorführung unbedingt' 'After the demo, be sure to'): sudo bash $0 aus${N}" ;;

  aus|off)
    set_bind ""
    ok "$(t 'Datenbank hört wieder nur lokal' 'database listens locally again')"
    for u in "$NEWUSER" "$OLDUSER"; do
      [ -n "$u" ] || continue
      for h in $(sql -N -e "SELECT Host FROM mysql.user WHERE User='$(q "$u")' AND Host NOT IN ('localhost','127.0.0.1')"); do
        sql -e "DROP USER IF EXISTS '$(q "$u")'@'$(q "$h")'"; ok "$(t 'Freigabe entfernt' 'grant removed'): $u@'$h'"
      done
    done
    ok "$(t 'Vorführungsmodus beendet' 'demo mode ended')" ;;

  status)
    echo "  bind-address: $(sql -N -e 'SELECT @@bind_address')"
    ss -ltnp 2>/dev/null | grep -E ':3306' | sed 's/^/    /' || true
    echo "  $(t 'Netz-Freigaben' 'network grants'):"
    sql -N -e "SELECT concat(user,'@',host) FROM mysql.user WHERE host NOT IN ('localhost','127.0.0.1') AND (user='$(q "$NEWUSER")' OR user='$(q "$OLDUSER")')" | sed 's/^/    /' || true ;;
  *) sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
