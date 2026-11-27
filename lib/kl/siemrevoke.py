# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""SIEM-Rückkanal: signierte Sperranfrage eines SIEM/SOAR an den keyleash-Server.

Die Anfrage kennt nur eine Richtung: sperren. Freigeben bleibt beim Admin.
Signiert wird alles außer der Signatur selbst, als kanonisches JSON mit festem Präfix,
mit Ed25519. Zeitstempel und Einmalwert verhindern das Wiederverwenden mitgeschnittener Anfragen.

SIEM back channel: signed revocation request from a SIEM/SOAR to the keyleash server. It only
revokes; lifting a revocation stays with the administrator.
"""
import json

PREFIX = b"keyleash-siem-revoke\n"
FIELDS = ("asset", "ts", "nonce", "rule", "reason", "evidence")
MAX_EVIDENCE = 1000


def message(req: dict) -> bytes:
    body = {k: req.get(k, "") for k in FIELDS}
    return PREFIX + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
