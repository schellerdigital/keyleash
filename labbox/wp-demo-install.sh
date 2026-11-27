#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Erweiterte Demo: eine bestimmte (auch ältere, verwundbare) WordPress-Version als ganz normale
# Standardinstallation einrichten – mit Passwort in wp-config.php, wie man sie überall findet.
# Danach stellt deploy/wp-keyleash.sh sie auf eine Maschinenidentität um.
# Extended demo: install a given (possibly old, vulnerable) WordPress version as a plain standard
# installation with a database password, as found everywhere; deploy/wp-keyleash.sh converts it later.
#
#   sudo bash labbox/wp-demo-install.sh ARCHIV [--allow CIDR] [--listen IP] [--force]
#     ARCHIV   wordpress-X.Y.Z.tar | .tar.gz | .zip
#     --allow  Netz, das die Seite aufrufen darf (Standard: das eigene /24); nie ins Internet stellen
#     --force  trotz abweichender Prüfsummen installieren (nur wenn ihr wisst, warum)
#   sudo bash labbox/wp-demo-install.sh --remove
#
# Vor der Installation werden alle Dateien gegen die offiziellen Prüfsummen von wordpress.org
# geprüft: Eine „verwundbare Version“ aus unbekannter Quelle könnte sonst eine Hintertür enthalten.
set -uo pipefail
export PATH="$PATH:/usr/sbin:/sbin"
DOC=/var/www/wpdemo DBN=wpdemo DBU=wpdemo SITE=wpdemo
ARCH="" ALLOW="" LISTEN="" FORCE=0 MODE=install LANGSEL=${KEYLEASH_LANG:-de}
while [ $# -gt 0 ]; do
  case "$1" in
    --allow) ALLOW=$2; shift 2 ;; --listen) LISTEN=$2; shift 2 ;; --force) FORCE=1; shift ;;
    --remove) MODE=remove; shift ;; --lang) LANGSEL=$2; shift 2 ;;
    -*) echo "unbekannt / unknown: $1"; exit 2 ;; *) ARCH=$1; shift ;;
  esac
done
t() { if [ "${LANGSEL:0:2}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
step() { echo; echo "▶ $*"; }
ok()   { echo "  ✔ $*"; }
warn() { echo "  ! $*"; }
die()  { echo "  ✘ $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "$(t 'als root ausführen (sudo)' 'run as root (sudo)')"
if command -v mariadb >/dev/null; then SQL=mariadb; else SQL=mysql; fi

if [ $MODE = remove ]; then
  a2dissite -q "$SITE" 2>/dev/null; rm -f /etc/apache2/sites-available/$SITE.conf /etc/apache2/conf-available/wpdemo-listen.conf
  a2disconf -q wpdemo-listen 2>/dev/null; systemctl reload apache2 2>/dev/null || apachectl -k graceful 2>/dev/null
  $SQL -e "DROP DATABASE IF EXISTS $DBN; DROP USER IF EXISTS '$DBU'@'localhost';" 2>/dev/null
  rm -rf "$DOC" /root/wpdemo-zugang.txt; ok "$(t 'Demo-WordPress entfernt' 'demo WordPress removed')"; exit 0
fi
[ -f "$ARCH" ] || die "$(t 'Archiv angeben, z. B.' 'pass the archive, e.g.') wordpress-7.1.2.tar"

step "$(t 'Archiv prüfen' 'Checking the archive')"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
case "$ARCH" in
  *.zip) command -v unzip >/dev/null || { apt-get install -y -qq unzip >/dev/null; }; unzip -q "$ARCH" -d "$W" ;;
  *) tar xf "$ARCH" -C "$W" ;;
esac || die "$(t 'Archiv nicht lesbar' 'archive not readable')"
SRC=$W/wordpress; [ -f "$SRC/wp-includes/version.php" ] || die "$(t 'kein WordPress-Archiv' 'not a WordPress archive')"
VER=$(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$SRC/wp-includes/version.php")
ok "WordPress $VER"
command -v curl >/dev/null || apt-get install -y -qq curl >/dev/null
SUMS=$W/sums.json
curl -fsS "https://api.wordpress.org/core/checksums/1.0/?version=$VER&locale=en_US" -o "$SUMS" \
  || die "$(t 'Prüfsummen von wordpress.org nicht abrufbar' 'cannot fetch checksums from wordpress.org')"
python3 - "$SRC" "$SUMS" "$VER" <<'PY' > "$W/report"
import hashlib, json, os, sys
src, sums, ver = sys.argv[1:4]
d = json.load(open(sums)).get("checksums")
if isinstance(d, dict) and ver in d:
    d = d[ver]
if not d:
    print("NOSUMS"); sys.exit(0)
bad, missing, extra = [], [], []
for rel, md5 in d.items():
    p = os.path.join(src, rel)
    if not os.path.exists(p):
        if not rel.startswith("wp-content/"):
            missing.append(rel)
        continue
    if hashlib.md5(open(p, "rb").read()).hexdigest() != md5:
        bad.append(rel)
for root, _, files in os.walk(src):
    for f in files:
        rel = os.path.relpath(os.path.join(root, f), src)
        if rel not in d and f.endswith((".php", ".phtml", ".phar")):
            extra.append(rel)
print(f"CHECKED {len(d)}")
for k, l in (("BAD", bad), ("MISSING", missing), ("EXTRA", extra)):
    for r in l:
        print(f"{k} {r}")
PY
grep -q '^NOSUMS' "$W/report" && die "$(t "wordpress.org kennt keine Prüfsummen für $VER" "wordpress.org has no checksums for $VER")"
ok "$(t 'Dateien geprüft' 'files checked'): $(sed -n 's/^CHECKED //p' "$W/report")"
if grep -qE '^(BAD|MISSING|EXTRA) ' "$W/report"; then
  grep -E '^(BAD|MISSING|EXTRA) ' "$W/report" | head -20 | sed 's/^/    /'
  [ $FORCE = 1 ] || die "$(t 'Archiv weicht vom Original ab – nicht installiert (--force übergeht das)' 'archive differs from the original – not installed (--force overrides)')"
  warn "$(t 'Abweichungen übergangen (--force)' 'differences overridden (--force)')"
else ok "$(t 'identisch mit dem Original von wordpress.org, keine zusätzlichen PHP-Dateien' 'identical to the wordpress.org original, no extra PHP files')"; fi

step "$(t 'Pakete' 'Packages')"
P="apache2 libapache2-mod-php php-mysql php-xml php-gd php-curl php-mbstring php-zip php-intl mariadb-server mariadb-client"
dpkg -s $P >/dev/null 2>&1 || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $P >/dev/null || die apt; }
if [ -d /run/systemd/system ]; then systemctl enable --now mariadb apache2 >/dev/null 2>&1; fi
ok "Apache, PHP $(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;'), MariaDB"

step "$(t 'Datenbank (Standard: Konto mit Passwort)' 'Database (standard: account with password)')"
DBP=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)
$SQL -e "CREATE DATABASE IF NOT EXISTS $DBN CHARACTER SET utf8mb4; DROP USER IF EXISTS '$DBU'@'localhost';
  CREATE USER '$DBU'@'localhost' IDENTIFIED BY '$DBP'; GRANT ALL ON $DBN.* TO '$DBU'@'localhost';" || die SQL
ok "$DBN / $DBU"

step "WordPress → $DOC"
rm -rf "$DOC"; mkdir -p "$DOC"; cp -a "$SRC/." "$DOC/"
SALTS=$(python3 -c "import secrets
for k in ['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT']:
    print(\"define( '%s', '%s' );\" % (k, secrets.token_urlsafe(48)))")
python3 - "$DOC/wp-config-sample.php" "$DOC/wp-config.php" "$DBN" "$DBU" "$DBP" "$SALTS" <<'PY'
import re, sys
src, dst, n, u, p, salts = sys.argv[1:7]
s = open(src).read()
s = s.replace("database_name_here", n).replace("username_here", u).replace("password_here", p)
s = re.sub(r"define\( 'AUTH_KEY'.*?define\( 'NONCE_SALT',\s*'put your unique phrase here' \);", lambda m: salts, s, flags=re.S)
# Demo-Version festhalten: keine automatischen Updates (sonst ist die verwundbare Version bald weg)
s = s.replace("/* Add any custom values between this line and the \"stop editing\" line. */",
              "/* Add any custom values between this line and the \"stop editing\" line. */\n"
              "define( 'AUTOMATIC_UPDATER_DISABLED', true );\ndefine( 'WP_AUTO_UPDATE_CORE', false );")
open(dst, "w").write(s)
PY
chown -R www-data:www-data "$DOC"; chmod 640 "$DOC/wp-config.php"
ok "wp-config.php ($(t 'Passwort, automatische Updates aus' 'password, automatic updates off'))"

step "Apache"
IP=${LISTEN:-$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
[ -n "$IP" ] || IP=127.0.0.1
[ -n "$ALLOW" ] || ALLOW=$(echo "$IP" | awk -F. '{print $1"."$2"."$3".0/24"}')
cat > /etc/apache2/sites-available/$SITE.conf <<EOF
# keyleash erweiterte Demo: absichtlich verwundbare WordPress-Version – nie ins Internet stellen
<VirtualHost *:80>
  ServerName $IP
  DocumentRoot $DOC
  <Directory $DOC>
    AllowOverride All
    Require ip 127.0.0.1 $ALLOW
  </Directory>
  ErrorLog \${APACHE_LOG_DIR}/wpdemo-error.log
  CustomLog \${APACHE_LOG_DIR}/wpdemo-access.log combined
</VirtualHost>
EOF
a2enmod -q rewrite >/dev/null 2>&1; for m in /etc/apache2/mods-available/php*.load; do [ -e "$m" ] && a2enmod -q "$(basename "$m" .load)" >/dev/null 2>&1; done; a2dissite -q 000-default >/dev/null 2>&1; a2ensite -q "$SITE" >/dev/null
if [ -d /run/systemd/system ]; then systemctl reload apache2 || systemctl restart apache2; else apachectl -k graceful 2>/dev/null || apachectl start; fi
sleep 1
curl -s "http://$IP/wp-admin/install.php" | grep -c "<?php" >/dev/null && die "$(t 'Apache liefert PHP als Text aus – mod_php nicht aktiv' 'Apache serves PHP as text – mod_php not active')"
ok "http://$IP/  ($(t 'erlaubt' 'allowed'): 127.0.0.1, $ALLOW)"

step "$(t 'Einrichtung' 'Installation')"
AP=$(openssl rand -base64 15 | tr -d '/+=' | cut -c1-16)
curl -sf -o /dev/null --data-urlencode "weblog_title=keyleash Demo-Blog" --data-urlencode "user_name=admin" \
  --data-urlencode "admin_password=$AP" --data-urlencode "admin_password2=$AP" --data-urlencode "pw_weak=1" \
  --data-urlencode "admin_email=admin@example.org" --data-urlencode "blog_public=0" \
  "http://$IP/wp-admin/install.php?step=2" || die "$(t 'Einrichtung fehlgeschlagen – siehe' 'installation failed – see') /var/log/apache2/wpdemo-error.log"
for _ in 1 2 3 4 5; do curl -s "http://$IP/" | grep -c "keyleash Demo-Blog" >/dev/null && break; sleep 2; done
curl -s "http://$IP/" | grep -c "keyleash Demo-Blog" >/dev/null || die "$(t 'Seite antwortet nicht wie erwartet' 'site does not respond as expected')"
umask 077; printf 'URL: http://%s/wp-admin/\nBenutzer/user: admin\nPasswort/password: %s\nDatenbank/database: %s / %s / %s\n' "$IP" "$AP" "$DBN" "$DBU" "$DBP" > /root/wpdemo-zugang.txt
ok "$(t 'WordPress' 'WordPress') $VER $(t 'eingerichtet, Zugangsdaten in' 'installed, credentials in') /root/wpdemo-zugang.txt"
echo
warn "$(t 'Absichtlich verwundbar: nur im Lab-Netz, nie per Portweiterleitung ins Internet.' 'Deliberately vulnerable: lab network only, never forward it to the internet.')"
echo "  $(t 'Weiter mit keyleash' 'Next, keyleash'): sudo bash deploy/wp-keyleash.sh check --wp $DOC"
