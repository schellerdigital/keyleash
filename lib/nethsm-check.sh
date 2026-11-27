# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Vor dem Serverstart: ist das NetHSM bereit? (per "source" laden, braucht $LAB und t aus lib/i18n.sh)
# Nach einem Neustart ist das NetHSM gesperrt (Locked) und antwortet auf alles mit 412 – statt eines
# Tracebacks sagen wir das und bieten im Terminal gleich das Entsperren an.
nethsm_ready() {
  local env="$LAB/keyleash.env" store url st a
  store=$(grep -oP '^KEYLEASH_KEYSTORE=\K\w+' "$env" 2>/dev/null | tail -1)
  [ "$store" = nethsm ] || return 0
  url=$(grep -oP '^KEYLEASH_NETHSM_URL=\K\S+' "$env" | tail -1)
  # nur der öffentliche Zustand, ohne Anmeldung – daher hier ohne Zertifikatsprüfung unkritisch
  st=$(curl -sk --max-time 5 "$url/api/v1/health/state" 2>/dev/null | grep -oP '"state"\s*:\s*"\K\w+')
  case "$st" in
    Operational) return 0 ;;
    Locked)
      echo "  ! $(t "NetHSM ist gesperrt (nach einem Neustart normal)" "NetHSM is locked (normal after a restart)"): $url"
      if [ -t 0 ] && [ -t 1 ]; then
        read -rp "  $(t 'Jetzt entsperren? [j/N] ' 'Unlock now? [y/N] ')" a
        if [[ "$a" =~ ^[jJyY] ]] && python3 "$LAB/tools/nethsm-setup.py" unlock; then return 0; fi
      fi
      echo "  → $(t 'entsperren' 'unlock'): python3 tools/nethsm-setup.py unlock"; return 1 ;;
    "") echo "  ✘ $(t 'NetHSM antwortet nicht' 'NetHSM does not respond'): $url – $(t 'läuft der Container?' 'is the container running?')"; return 1 ;;
    *)  echo "  ✘ NetHSM: $st ($url)"; return 1 ;;
  esac
}
