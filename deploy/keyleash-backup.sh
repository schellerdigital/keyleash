#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Sicherung des keyleash-Servers: Zustand (/var/lib/keyleash) und Konfiguration (/etc/keyleash),
# immer verschlüsselt. Läuft täglich über keyleash-backup.timer oder von Hand als root.
# Backup of the keyleash server: state and configuration, always encrypted.
#
# Einstellungen in /etc/keyleash/keyleash.env:
#   KEYLEASH_BACKUP_DIR=/var/backups/keyleash      Ziel (besser: ein eingehängtes Fremdsystem)
#   KEYLEASH_BACKUP_KEEP=14                        so viele Sicherungen behalten
#   KEYLEASH_BACKUP_AGE_RECIPIENT=age1…            öffentlicher age-Schlüssel (bevorzugt), oder
#   KEYLEASH_BACKUP_GPG_RECIPIENT=ID               GPG-Empfänger
# Ohne Empfänger bricht die Sicherung ab: Der Zustand enthält Schlüssel (ohne NetHSM).
#
#   keyleash-backup                 Sicherung anlegen
#   keyleash-backup --restore DATEI Hinweise zur Wiederherstellung ausgeben
set -euo pipefail
ENV=${KEYLEASH_ENV:-/etc/keyleash/keyleash.env}
val() { sed -n "s/^$1=//p" "$ENV" 2>/dev/null | tail -1 | sed 's/[[:space:]]*#.*$//; s/^"//; s/"$//'; }
LANGSEL=$(val KEYLEASH_LANG); LANGSEL=${LANGSEL:-de}
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
[ "$(id -u)" = 0 ] || { echo "$(t 'als root ausführen' 'run as root')"; exit 1; }
STATE=$(val KEYLEASH_STATE); STATE=${STATE:-/var/lib/keyleash}
SIG=""; for d in var/lib/keyleash-remotesign etc/keyleash-remotesign; do [ -d "/$d" ] && SIG="$SIG $d"; done   # Signaturdienst
DEST=$(val KEYLEASH_BACKUP_DIR); DEST=${DEST:-/var/backups/keyleash}
KEEP=$(val KEYLEASH_BACKUP_KEEP); KEEP=${KEEP:-14}
AGE=$(val KEYLEASH_BACKUP_AGE_RECIPIENT); GPGR=$(val KEYLEASH_BACKUP_GPG_RECIPIENT)

if [ "${1:-}" = --restore ]; then
  cat <<EOF
$(t 'Wiederherstellung (auf einem neu installierten Server, Dienst gestoppt):' 'Restore (on a freshly installed server, service stopped):')
  systemctl stop keyleash-server
  age -d -i SCHLUESSEL.txt ${2:-DATEI.tar.gz.age} | tar xzf - -C /      # $(t 'oder' 'or'): gpg -d DATEI.tar.gz.gpg | tar xzf - -C /
  chown -R keyleash:keyleash $STATE && chmod 700 $STATE
  [ -d /var/lib/keyleash-remotesign ] && chown -R keyleash-remotesign:keyleash-remotesign /var/lib/keyleash-remotesign && chmod 700 /var/lib/keyleash-remotesign
  systemctl start keyleash-remotesign 2>/dev/null || true
  systemctl start keyleash-server && keyleash-admin hosts
EOF
  exit 0
fi

[ -n "$AGE$GPGR" ] || { echo "✘ $(t 'kein Empfänger für die Verschlüsselung (KEYLEASH_BACKUP_AGE_RECIPIENT oder KEYLEASH_BACKUP_GPG_RECIPIENT)' 'no encryption recipient (KEYLEASH_BACKUP_AGE_RECIPIENT or KEYLEASH_BACKUP_GPG_RECIPIENT)')" >&2; exit 2; }
mkdir -p "$DEST"; chmod 700 "$DEST"
STAMP=$(date +%Y%m%d-%H%M%S)
if [ -n "$AGE" ]; then
  command -v age >/dev/null || { echo "✘ age fehlt / missing: apt install age" >&2; exit 2; }
  OUT=$DEST/keyleash-$STAMP.tar.gz.age
  tar czf - -C / "${STATE#/}" etc/keyleash $SIG | age -r "$AGE" -o "$OUT"
else
  OUT=$DEST/keyleash-$STAMP.tar.gz.gpg
  tar czf - -C / "${STATE#/}" etc/keyleash $SIG | gpg --batch --yes --trust-model always -e -r "$GPGR" -o "$OUT"
fi
chmod 600 "$OUT"
ls -1t "$DEST"/keyleash-*.tar.gz.* 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
logger -t keyleash-backup "backup $OUT ($(du -h "$OUT" | cut -f1))" 2>/dev/null || true
echo "✔ $OUT"
grep -q '^KEYLEASH_KEYSTORE=nethsm' "$ENV" && echo "  $(t 'Hinweis: Ticket- und CA-Schlüssel liegen im NetHSM und sind nicht Teil dieser Sicherung – NetHSM-eigene Sicherung nutzen.' 'Note: ticket and CA keys live in the NetHSM and are not part of this backup – use the NetHSM backup.')"
exit 0
