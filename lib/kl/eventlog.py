# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Windows-Ereignisprotokoll: SIEM-Ereignisse zusätzlich ins Protokoll "keyleash" schreiben.

Eigenes Protokoll unter "Anwendungs- und Dienstprotokolle\\keyleash", Quelle "keyleash-server". Die Quelle legt
windows/server/install-server.ps1 an (Administrator); fehlt sie, bleibt das Ereignisprotokoll aus (Hinweis beim
Start), siem.jsonl und syslog laufen unverändert weiter. Ausschalten: KEYLEASH_EVENTLOG=0.

Ereignis-IDs sind sprachunabhängig (vom internen Code abgeleitet) und stabil, damit Windows-Ereignisweiterleitung
oder ein SIEM danach filtern kann; der Typ (Information/Warnung/Fehler) folgt dem Schweregrad info/warn/alarm.
Ohne eigenes Ereignis (unbekannter Code) gilt ID 1.
"""
import os

LOG = "keyleash"
SOURCE = "keyleash-server"

# Interner Code -> Ereignis-ID. Bestehende Nummern nie umbelegen, nur ergänzen.
IDS = {
    "ticket_erteilt": 100, "ticket_verweigert": 101, "anfrage_verweigert": 102, "anfrage_fehlerhaft": 103,
    "enroll_gestartet": 110, "enroll_wartet_auf_freigabe": 111, "enroll_erfolgreich": 112,
    "machine_key_ausgegeben": 120, "machine_key_rotiert": 121, "machine_key_fremd": 122,
    "machine_key_einmal_akzeptiert": 123,
    "kurzzertifikat_ausgestellt": 130,
    "remote_eingerichtet": 140, "remote_signiert": 141, "remote_entschluesselt": 142,
    "code_baseline_gesetzt": 150, "code_veraendert": 151, "code_wieder_unveraendert": 152, "code_gesperrt": 153,
    "code_verweigert": 154,          # Anfrage abgelehnt wegen Code-Prüfung (grund code_*)
    "tpm_uhr_abweichung": 160, "tpm_uhr_ruecksprung": 161, "tpm_uhr_unsicher": 162, "viele_neustarts": 163,
    "auto_gesperrt": 170, "siem_gesperrt": 171, "sperr_hook": 172, "signer_sperre_fehlgeschlagen": 173,
    "signer_nur_admin": 174,
    "signaturvolumen_auffaellig": 180, "ausserhalb_betriebsfenster": 181, "erneuerung_ausgeblieben": 182,
    "neuer_signaturzweck": 183, "zweckschluessel_erstellt": 184, "referenz_aktualisiert": 185,
    "admin": 200,                    # alle admin_* (revoke, unrevoke, enroll-approve, codeaccept, …)
}
TYPES = {"alarm": 1, "warn": 2}      # EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE; sonst INFORMATION (4)
MAX_CHARS = 31000                    # Grenze je Zeichenkette bei ReportEvent: 31839


def event_id(internal: str, details: dict) -> int:
    if internal.startswith("admin_"):
        return IDS["admin"]
    grund = str(details.get("grund", ""))
    if internal in ("ticket_verweigert", "anfrage_verweigert") and grund.startswith("code_"):
        return IDS["code_verweigert"]
    return IDS.get(internal, 1)


class EventLog:
    """Schreibt ins Windows-Ereignisprotokoll; auf anderen Systemen oder ohne registrierte Quelle: nichts."""

    def __init__(self, enabled=True):
        self.handle = None
        self.note = None
        if os.name != "nt" or not enabled:
            return
        import winreg
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                           rf"SYSTEM\CurrentControlSet\Services\EventLog\{LOG}\{SOURCE}"))
        except OSError:
            self.note = (f"Ereignisprotokoll '{LOG}' / Quelle '{SOURCE}' nicht eingerichtet – "
                         "install-server.ps1 erneut ausführen (legt sie an); bis dahin nur siem.jsonl/syslog")
            return
        import ctypes
        from ctypes import wintypes
        a = ctypes.WinDLL("advapi32", use_last_error=True)
        a.RegisterEventSourceW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        a.RegisterEventSourceW.restype = wintypes.HANDLE
        a.ReportEventW.argtypes = [wintypes.HANDLE, wintypes.WORD, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p,
                                   wintypes.WORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPCWSTR), ctypes.c_void_p]
        a.ReportEventW.restype = wintypes.BOOL
        h = a.RegisterEventSourceW(None, SOURCE)
        if not h:
            self.note = f"RegisterEventSource({SOURCE}) fehlgeschlagen: Fehler {ctypes.get_last_error()}"
            return
        self._a, self._ct, self._wt, self.handle = a, ctypes, wintypes, h

    def write(self, internal: str, severity: str, details: dict, text: str):
        if not self.handle:
            return
        ct, wt = self._ct, self._wt
        strings = (wt.LPCWSTR * 1)(text[:MAX_CHARS])
        if not self._a.ReportEventW(self.handle, TYPES.get(severity, 4), 0, event_id(internal, details),
                                    None, 1, 0, strings, None):
            # Ereignisprotokoll ist Zusatz: Fehler nur melden, nie den Server aufhalten
            print(f"! Ereignisprotokoll: ReportEvent fehlgeschlagen (Fehler {ct.get_last_error()})", flush=True)
