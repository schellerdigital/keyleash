#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Demo: Was erbeutet ein Angreifer, der Code im PHP-Prozess ausführt (z. B. über PHP2Shell)?
# Kein Exploit: Das Skript tut als Webserver-Benutzer genau das, was ein Angreifer danach tut –
# Konfiguration und alles Lesbare einsammeln – und probiert die Beute später an der Datenbank aus.
# Demo: what does an attacker running code in the PHP process (e.g. via PHP2Shell) obtain?
# No exploit: as the web server user it does what an attacker does next, then tries the loot later.
#
#   sudo bash wp-angriff-demo.sh einbruch            Beute einsammeln (als Webserver-Benutzer)
#   sudo bash wp-angriff-demo.sh nutzen [ORDNER]     Beute an der Datenbank ausprobieren (Standard: letzte)
#   sudo bash wp-angriff-demo.sh beobachten [ORDNER] alle 15 s ausprobieren, bis nichts mehr geht
#   sudo bash wp-angriff-demo.sh aufraeumen          gesammelte Beute löschen
#
# Vorführung: einbruch → nutzen (observe: Passwort geht dauerhaft) → enforce → einbruch → nutzen
# (nur Zertifikat, läuft ab) → auf dem Server keyleash-admin revoke HOST → beobachten
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
CONF=/etc/keyleash/wp.conf LOOT=/root/keyleash-beute
cv() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | tail -1; }
LANGSEL=${KEYLEASH_LANG:-$(cv LANG)}; LANGSEL=${LANGSEL:-de}
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
if [ -t 1 ]; then R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' B=$'\e[1m' N=$'\e[0m'; else R= G= Y= B= N=; fi
say()  { echo "  $*"; }
good() { echo "  ${G}✔${N} $*"; }
bad()  { echo "  ${R}✘${N} $*"; }
die()  { echo "  ${R}✘ $*${N}" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "$(t 'als root ausführen (sudo)' 'run as root (sudo)')"
[ -f "$CONF" ] || die "$(t 'keyleash ist auf diesem Server nicht eingerichtet' 'keyleash is not set up on this server') ($CONF)"
CFG=$(cv CFG); [ -n "$CFG" ] || CFG=$(cv WP)/wp-config.php
WEBUSER=$(cv WEBUSER)
if command -v mariadb >/dev/null; then SQLC=mariadb; else SQLC=mysql; fi

cfgval() {   # cfgval DATEI KONSTANTE
  python3 - "$1" "$2" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
m = re.search(r"define\(\s*['\"]%s['\"]\s*,\s*(['\"])(.*?)(?<!\\)\1\s*\)" % re.escape(sys.argv[2]), s)
print(m.group(2) if m else "")
PY
}

einbruch() {
  local d; d=$LOOT/$(date +%Y%m%d-%H%M%S); mkdir -p "$d"; chmod 700 "$LOOT" "$d"
  echo; echo "${B}▶ $(t 'Einbruch: Codeausführung als' 'Break-in: code execution as') $WEBUSER ($(t 'simuliert' 'simulated'))${N}"
  say "$(t 'Der Angreifer liest, was der PHP-Prozess lesen darf:' 'The attacker reads what the PHP process may read:')"
  if runuser -u "$WEBUSER" -- cat "$CFG" > "$d/config.php" 2>/dev/null; then
    good "$(t 'Konfiguration' 'configuration') $CFG"
  else bad "$(t 'Konfiguration nicht lesbar' 'configuration not readable')"; fi
  local pw tls; pw=$(cfgval "$d/config.php" DB_PASSWORD); tls=$(cfgval "$d/config.php" KEYLEASH_DB_TLS_DIR)
  if [ -n "$pw" ]; then echo "  ${R}${B}→ $(t 'Datenbank-Passwort gefunden' 'database password found'): ${pw:0:3}…${N}  ($(t 'Benutzer' 'user') $(cfgval "$d/config.php" DB_USER))"
  else good "$(t 'kein Datenbank-Passwort in der Konfiguration' 'no database password in the configuration')"; fi
  if [ -n "$tls" ] && runuser -u "$WEBUSER" -- test -r "$tls/current/key.pem"; then
    runuser -u "$WEBUSER" -- cat "$tls/current/key.pem" > "$d/key.pem"; runuser -u "$WEBUSER" -- cat "$tls/current/cert.pem" > "$d/cert.pem"
    local until; until=$(openssl x509 -in "$d/cert.pem" -noout -enddate | cut -d= -f2)
    echo "  ${Y}→ $(t 'Kurzzeit-Zertifikat samt Schlüssel kopiert, gültig bis' 'short-lived certificate and key copied, valid until') $(date -d "$until" '+%H:%M:%S')${N}"
  fi
  if runuser -u "$WEBUSER" -- test -r /var/lib/keyleash-agent/agent/key.auth 2>/dev/null; then bad "$(t 'Maschinenschlüssel-Zugang lesbar (sollte nicht sein)' 'machine key access readable (should not be)')"
  else good "$(t 'TPM-Schlüssel des Agenten: kein Zugriff (liegt im TPM, Agent-Zustand nur für keyleash-agent)' 'agent TPM key: no access (lives in the TPM, agent state for keyleash-agent only)')"; fi
  printf 'DB_USER=%s\nDB_NAME=%s\nDB_HOST=%s\nCERT_USER=%s\nSTOLEN=%s\n' "$(cfgval "$d/config.php" DB_USER)" "$(cfgval "$d/config.php" DB_NAME)" \
    "$(cfgval "$d/config.php" DB_HOST)" "$(cfgval "$d/config.php" KEYLEASH_DB_USER)" "$(date +%s)" > "$d/meta"
  say "$(t 'Beute' 'loot'): $d"
}

latest() { ls -1d "$LOOT"/2* 2>/dev/null | tail -1; }
try_loot() {   # try_loot ORDNER → Ergebnisse, Rückgabe 0 wenn irgendein Zugang ging
  local d=$1 any=1 host port pw out
  # shellcheck disable=SC1091
  . "$d/meta"; host=${DB_HOST%%:*}; [ "$host" = localhost ] && host=127.0.0.1
  port=3306; [[ "$DB_HOST" == *:* ]] && port=${DB_HOST##*:}
  pw=$(cfgval "$d/config.php" DB_PASSWORD)
  if [ -n "$pw" ]; then
    if out=$(MYSQL_PWD="$pw" $SQLC -h "$host" -P "$port" -u "$DB_USER" --skip-ssl -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>&1); then
      echo "  ${R}${B}✔ $(t 'Passwort funktioniert' 'password works'): $out $(t 'Tabellen lesbar – dauerhaft, bis jemand das Passwort ändert' 'tables readable – permanently, until someone changes the password')${N}"; any=0
    else good "$(t 'Passwort abgewiesen' 'password refused'): ${out##*: }"; fi
  else say "$(t 'kein Passwort erbeutet' 'no password in the loot')"; fi
  if [ -f "$d/cert.pem" ]; then
    if out=$($SQLC -h "$host" -P "$port" -u "$CERT_USER" --ssl-cert="$d/cert.pem" --ssl-key="$d/key.pem" --skip-ssl-verify-server-cert -N \
          -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME'" 2>&1); then
      local left; left=$(( $(date -d "$(openssl x509 -in "$d/cert.pem" -noout -enddate | cut -d= -f2)" +%s) - $(date +%s) ))
      echo "  ${Y}✔ $(t 'gestohlenes Zertifikat funktioniert noch' 'stolen certificate still works'): $out $(t 'Tabellen – noch' 'tables – for another') ${left}s${N}"; any=0
    else good "$(t 'gestohlenes Zertifikat abgewiesen' 'stolen certificate refused'): $(echo "$out" | tail -1 | sed 's/^ERROR [0-9]* ([^)]*): //')"; fi
  fi
  return $any
}

case "${1:-}" in
  einbruch|breakin) einbruch ;;
  nutzen|use)
    d=${2:-$(latest)}; [ -n "$d" ] && [ -f "$d/meta" ] || die "$(t 'keine Beute – zuerst einbruch' 'no loot – run einbruch first')"
    echo; echo "${B}▶ $(t 'Später: der Angreifer nutzt die Beute' 'Later: the attacker uses the loot') ($(basename "$d"); $(t "erbeutet vor $(( $(date +%s) - $(sed -n 's/^STOLEN=//p' "$d/meta") )) s" "stolen $(( $(date +%s) - $(sed -n 's/^STOLEN=//p' "$d/meta") )) s ago"))${N}"
    try_loot "$d" ;;
  beobachten|watch)
    d=${2:-$(latest)}; [ -n "$d" ] && [ -f "$d/meta" ] || die "$(t 'keine Beute – zuerst einbruch' 'no loot – run einbruch first')"
    echo; echo "${B}▶ $(t 'Beute alle 15 s ausprobieren (Abbruch: Strg+C)' 'trying the loot every 15 s (stop: Ctrl+C)')${N}"
    while echo "  [$(date +%H:%M:%S)]" && try_loot "$d"; do sleep 15; done
    echo "  ${G}${B}$(t 'Die Beute ist wertlos.' 'The loot is worthless.')${N}" ;;
  aufraeumen|cleanup) rm -rf "$LOOT"; good "$(t 'Beute gelöscht' 'loot deleted')" ;;
  *) sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
