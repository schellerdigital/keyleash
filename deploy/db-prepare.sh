#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Datenbankseite für keyleash + WordPress. Läuft auf dem Datenbankserver als root – lokal
# (von wp-keyleash.sh aufgerufen) oder kopiert auf einen eigenen DB-Server. Eigenständig:
# braucht nur bash, openssl und mariadb/mysql.
# Database side for keyleash + WordPress. Runs on the database server as root, either locally
# (called by wp-keyleash.sh) or copied to a separate DB server. Self-contained.
#
#   db-prepare.sh prepare  --ca CA.pem --db NAME --old-user U --new-user N --subject S --issuer I
#                          --client-host H[,H2] [--server-name NAME] [--lang de|en]
#        TLS einschalten (keyleash-CA zusätzlich als Client-CA), Konto N ohne Passwort nur mit
#        Zertifikat anlegen, Rechte von U übernehmen. Gibt das Serverzertifikat aus (für Pinning).
#   db-prepare.sh lock-old   --old-user U       Passwortkonto sperren (Betriebsart enforce)
#   db-prepare.sh unlock-old --old-user U       Passwortkonto entsperren (Notzugang, Rückbau)
#   db-prepare.sh kill-new   --new-user N       Zertifikatskonto sperren und Verbindungen beenden (Sperre)
#   db-prepare.sh remove     --new-user N       Zertifikatskonto und keyleash-TLS-Konfiguration entfernen
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
LANGSEL=${KEYLEASH_LANG:-de}
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
ok()   { echo "  ✔ $*"; }
warn() { echo "  ! $*"; }
die()  { echo "  ✘ $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "$(t 'als root ausführen' 'run as root')"

ACTION=${1:-}; shift || true
CA="" DB="" OLD="" NEW="" SUBJ="" ISS="" CLIENTS="" SNAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ca) CA=$2; shift 2 ;;  --db) DB=$2; shift 2 ;;  --old-user) OLD=$2; shift 2 ;;
    --new-user) NEW=$2; shift 2 ;;  --subject) SUBJ=$2; shift 2 ;;  --issuer) ISS=$2; shift 2 ;;
    --client-host) CLIENTS=$2; shift 2 ;;  --server-name) SNAME=$2; shift 2 ;;
    --lang) LANGSEL=$2; shift 2 ;;
    *) die "$(t 'unbekannte Option' 'unknown option'): $1" ;;
  esac
done

if command -v mariadb >/dev/null; then SQLBIN=mariadb; else SQLBIN=mysql; fi
sql() { "$SQLBIN" --protocol=socket -u root "$@"; }
sql -N -e 'SELECT 1' >/dev/null 2>&1 || die "$(t 'keine Verbindung als root über den Unix-Socket' 'cannot connect as root via the unix socket')"
VER=$(sql -N -e 'SELECT VERSION()')
IS_MARIA=0; [[ "$VER" == *MariaDB* ]] && IS_MARIA=1
# Unter /etc/mysql darf die Datenbank lesen (AppArmor-Profil von Ubuntu/Debian); sonst eigener Ordner
if [ -d /etc/mysql ]; then ETC=/etc/mysql/keyleash; else ETC=/etc/keyleash-db; fi
q() { printf "%s" "$1" | sed "s/'/''/g"; }   # SQL-Literal
hosts_of() { sql -N -e "SELECT Host FROM mysql.user WHERE User='$(q "$1")'"; }
valid_name() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,32}$ ]] || die "$(t 'ungültiger Name' 'invalid name'): $1"; }

conf_file() {
  if [ -d /etc/mysql/mariadb.conf.d ]; then echo /etc/mysql/mariadb.conf.d/90-keyleash.cnf
  elif [ -d /etc/mysql/mysql.conf.d ]; then echo /etc/mysql/mysql.conf.d/90-keyleash.cnf
  elif [ -d /etc/my.cnf.d ]; then echo /etc/my.cnf.d/90-keyleash.cnf
  else echo /etc/mysql/conf.d/90-keyleash.cnf; fi
}

restart_db() {
  if [ -d /run/systemd/system ]; then
    for u in mariadb mysql mysqld; do systemctl list-unit-files "$u.service" >/dev/null 2>&1 && { systemctl restart "$u" 2>/dev/null || true; break; }; done
  else   # ohne systemd (Container, Tests)
    pkill -x mariadbd 2>/dev/null || pkill -x mysqld 2>/dev/null || true; sleep 2
    mkdir -p /run/mysqld && chown mysql: /run/mysqld
    (nohup mysqld_safe --user=mysql >/dev/null 2>&1 &)
  fi
  for _ in $(seq 40); do sql -N -e 'SELECT 1' >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

prepare() {
  for v in CA DB OLD NEW SUBJ ISS CLIENTS; do [ -n "${!v}" ] || die "$(t 'fehlt' 'missing'): --$(echo "$v" | tr 'A-Z' 'a-z')"; done
  valid_name "$OLD"; valid_name "$NEW"; [ -f "$CA" ] || die "CA: $CA"
  echo "▶ $(t 'Datenbank' 'Database'): $VER"
  mkdir -p "$ETC"; chmod 755 "$ETC"
  # Client-CA: keyleash-CA plus eine schon konfigurierte CA (bestehende TLS-Clients bleiben gültig)
  local cur_ca cur_cert cur_key
  cur_ca=$(sql -N -e "SELECT @@ssl_ca" 2>/dev/null || true); cur_cert=$(sql -N -e "SELECT @@ssl_cert" 2>/dev/null || true)
  cur_key=$(sql -N -e "SELECT @@ssl_key" 2>/dev/null || true)
  [ "$cur_ca" = NULL ] && cur_ca=""; [ "$cur_cert" = NULL ] && cur_cert=""; [ "$cur_key" = NULL ] && cur_key=""
  { cat "$CA"; if [ -n "$cur_ca" ] && [ "$cur_ca" != "$ETC/client-ca.pem" ] && [ -f "$cur_ca" ]; then cat "$cur_ca"; fi; } > "$ETC/client-ca.pem.new"
  mv "$ETC/client-ca.pem.new" "$ETC/client-ca.pem"
  if [ -z "$cur_cert" ] || [ "$cur_cert" = "$ETC/server.pem" ]; then
    if [ -f "$ETC/server.pem" ] && [ -n "$SNAME" ] && ! openssl x509 -in "$ETC/server.pem" -noout -ext subjectAltName 2>/dev/null | grep -qE "(DNS|IP Address):$SNAME(,|$)"; then
      mv "$ETC/server.pem" "$ETC/server.pem.alt"; mv "$ETC/server-key.pem" "$ETC/server-key.pem.alt"
      warn "$(t "Serverzertifikat passte nicht zu $SNAME – wird neu erzeugt" "server certificate did not match $SNAME – recreating")"
    fi
    if [ ! -f "$ETC/server.pem" ]; then
      local n=${SNAME:-$(hostname -f 2>/dev/null || hostname)} san
      if [[ "$n" =~ ^[0-9.]+$|: ]]; then san="IP:$n"; else san="DNS:$n"; fi
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1095 -subj "/CN=$n" \
        -addext "subjectAltName=$san,DNS:localhost,IP:127.0.0.1" \
        -keyout "$ETC/server-key.pem" -out "$ETC/server.pem" 2>/dev/null
      ok "$(t 'Serverzertifikat der Datenbank erzeugt' 'database server certificate created'): $ETC/server.pem ($san)"
    fi
    cur_cert=$ETC/server.pem; cur_key=$ETC/server-key.pem
  else ok "$(t 'vorhandenes Serverzertifikat bleibt' 'existing server certificate kept'): $cur_cert"; fi
  chown -R mysql: "$ETC" 2>/dev/null || true; chmod 600 "$ETC/server-key.pem" 2>/dev/null || true
  local cnf; cnf=$(conf_file)
  local want; want=$(printf '# keyleash: TLS mit Client-Zertifikaten der keyleash-CA (deploy/db-prepare.sh)\n[mysqld]\nssl_ca   = %s\nssl_cert = %s\nssl_key  = %s\n' \
    "$ETC/client-ca.pem" "$cur_cert" "$cur_key")
  if [ ! -f "$cnf" ] || [ "$(cat "$cnf")" != "$want" ]; then
    local old=""; [ -f "$cnf" ] && old=$(cat "$cnf")
    printf '%s\n' "$want" > "$cnf"
    ok "$(t 'Konfiguration' 'configuration'): $cnf"
    warn "$(t 'Datenbank wird neu gestartet (wenige Sekunden)' 'restarting the database (a few seconds)')"
    if ! restart_db; then   # Probestart gescheitert: alte Konfiguration zurück, Datenbank wieder hochfahren
      if [ -n "$old" ]; then printf '%s\n' "$old" > "$cnf"; else rm -f "$cnf"; fi
      warn "$(t 'Datenbank startet mit TLS-Konfiguration nicht – alte Konfiguration wiederhergestellt' 'database does not start with the TLS configuration – old configuration restored')"
      restart_db || die "$(t 'Datenbank startet auch mit der alten Konfiguration nicht – bitte sofort prüfen' 'database does not start with the old configuration either – check immediately'): journalctl -u mariadb"
      ok "$(t 'Datenbank läuft wieder wie vorher' 'database running again as before')"
      dmesg 2>/dev/null | grep -i 'apparmor="DENIED".*mariadbd\|apparmor="DENIED".*mysqld' | tail -2 | sed 's/^/    /' || true
      die "$(t 'Ursache in journalctl -u mariadb (oft AppArmor/SELinux beim Lesen der Zertifikate)' 'cause in journalctl -u mariadb (often AppArmor/SELinux reading the certificates)')"
    fi
  fi
  [ "$(sql -N -e "SHOW VARIABLES LIKE 'have_ssl'" | awk '{print $2}')" = YES ] || die "$(t 'TLS nicht aktiv' 'TLS not active')"
  ok "TLS $(t 'aktiv' 'active')"

  # Zertifikatskonto: kein Passwort, nur Zertifikat mit genau diesem Subject und Issuer
  local oldhost c; oldhost=""
  for c in ${CLIENTS//,/ } %; do hosts_of "$OLD" | grep -qxF "$c" && { oldhost=$c; break; }; done
  [ -n "$oldhost" ] || oldhost=$(hosts_of "$OLD" | head -1)
  [ -n "$oldhost" ] || die "$(t 'Konto nicht gefunden' 'account not found'): $OLD"
  local h grants line
  grants=$(sql -N -e "SHOW GRANTS FOR '$(q "$OLD")'@'$(q "$oldhost")'")
  IFS=',' read -ra HS <<< "$CLIENTS"
  for h in "${HS[@]}"; do
    sql -e "DROP USER IF EXISTS '$(q "$NEW")'@'$(q "$h")'"
    sql -e "CREATE USER '$(q "$NEW")'@'$(q "$h")' REQUIRE SUBJECT '$(q "$SUBJ")' AND ISSUER '$(q "$ISS")'"
    while IFS= read -r line; do
      [[ "$line" == GRANT* ]] || continue
      line=$(printf '%s' "$line" | sed -E "s/ TO [\`'][^\`']+[\`']@[\`'][^\`']+[\`']/ TO '$(q "$NEW")'@'$(q "$h")'/; s/ IDENTIFIED (BY PASSWORD|VIA|WITH) .*$//")
      [[ "$line" == "GRANT USAGE ON *.*"* ]] && continue
      sql -e "$line" || die "GRANT: $line"
    done <<< "$grants"
  done
  ok "$(t 'Konto' 'account') $NEW@{$CLIENTS} $(t 'ohne Passwort, nur Zertifikat' 'without password, certificate only'): $SUBJ"
  ok "$(t 'Rechte übernommen von' 'privileges copied from') $OLD@$oldhost"
  echo "SERVER_CERT=$cur_cert"
}

lock_old()   { local h; valid_name "$OLD"; for h in $(hosts_of "$OLD"); do sql -e "ALTER USER '$(q "$OLD")'@'$(q "$h")' ACCOUNT LOCK"; done
               ok "$(t 'Passwortkonto gesperrt' 'password account locked'): $OLD"; }
unlock_old() { local h; valid_name "$OLD"; for h in $(hosts_of "$OLD"); do sql -e "ALTER USER '$(q "$OLD")'@'$(q "$h")' ACCOUNT UNLOCK"; done
               ok "$(t 'Passwortkonto entsperrt' 'password account unlocked'): $OLD"; }
kill_new() {
  local h id n=0; valid_name "$NEW"
  for h in $(hosts_of "$NEW"); do sql -e "ALTER USER '$(q "$NEW")'@'$(q "$h")' ACCOUNT LOCK"; done
  for id in $(sql -N -e "SELECT id FROM information_schema.processlist WHERE user='$(q "$NEW")'"); do sql -e "KILL CONNECTION $id" 2>/dev/null && n=$((n+1)); done
  ok "$(t "Zertifikatskonto gesperrt, $n Verbindung(en) beendet" "certificate account locked, $n connection(s) ended"): $NEW"
}
unkill_new() { local h; valid_name "$NEW"; for h in $(hosts_of "$NEW"); do sql -e "ALTER USER '$(q "$NEW")'@'$(q "$h")' ACCOUNT UNLOCK"; done
               ok "$(t 'Zertifikatskonto entsperrt' 'certificate account unlocked'): $NEW"; }
remove() {
  local h; valid_name "$NEW"
  for h in $(hosts_of "$NEW"); do sql -e "DROP USER '$(q "$NEW")'@'$(q "$h")'"; done
  ok "$(t 'Zertifikatskonto entfernt' 'certificate account removed'): $NEW"
  if [ -f "$(conf_file)" ]; then rm -f "$(conf_file)"; restart_db || die "$(t 'Datenbank startet nicht' 'database does not start')"; ok "$(t 'keyleash-TLS-Konfiguration entfernt' 'keyleash TLS configuration removed')"; fi
}

case "$ACTION" in
  prepare) prepare ;; lock-old) lock_old ;; unlock-old) unlock_old ;;
  kill-new) kill_new ;; unkill-new) unkill_new ;; remove) remove ;;
  *) sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
