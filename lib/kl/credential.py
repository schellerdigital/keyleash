# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""TPM2_MakeCredential in Python, ohne TPM und ohne tpm2-tools (damit der Server auch unter Windows läuft).

Ein Geheimnis wird für den Endorsement Key eines TPM verschlüsselt und an den Namen des Attestation Keys
gebunden. Nur ein TPM, das beide Schlüssel hat, kann es mit TPM2_ActivateCredential wieder auspacken.
Ablauf nach TPM 2.0 Teil 1, Abschnitte 24 (Credential Protection) und 11.4.10 (KDFa); Ausgabeformat wie
tpm2_makecredential (Magic 0xBADCC0DE, Version 1, TPM2B_ID_OBJECT, TPM2B_ENCRYPTED_SECRET).

TPM2_MakeCredential in Python, without a TPM or tpm2-tools (so the server also runs on Windows).
Supports RSA endorsement keys with an AES-CFB symmetric definition (the TCG default EK templates).
"""
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
try:                                   # neuere cryptography: CFB liegt unter "decrepit"
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:                    # ältere (z. B. Ubuntu 24.04: 41.x)
    from cryptography.hazmat.primitives.ciphers.modes import CFB

from kl.tpmstruct import Reader

TPM_ALG_RSA, TPM_ALG_SHA256, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_NULL = 0x0001, 0x000B, 0x0006, 0x0043, 0x0010
MAGIC, VERSION = 0xBADCC0DE, 1


def kdfa(key: bytes, label: bytes, context_u: bytes, context_v: bytes, bits: int) -> bytes:
    """KDFa mit SHA-256 (SP 800-108 Zählermodus, HMAC). label ohne abschließende Null; sie wird ergänzt."""
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack(">I", i) + label + b"\0" + context_u + context_v + struct.pack(">I", bits),
                        hashlib.sha256).digest()
        i += 1
    return out[:(bits + 7) // 8]


def _ek_params(ek_tpm2b_public: bytes):
    r = Reader(ek_tpm2b_public)
    p = Reader(r.tpm2b())
    if p.u16() != TPM_ALG_RSA:
        raise ValueError("EK: nur RSA wird unterstützt")
    if p.u16() != TPM_ALG_SHA256:
        raise ValueError("EK: nameAlg muss SHA-256 sein")
    p.u32()                       # Attribute
    p.tpm2b()                     # authPolicy
    sym = p.u16()
    if sym != TPM_ALG_AES:
        raise ValueError("EK: symmetrischer Algorithmus muss AES sein")
    sym_bits, sym_mode = p.u16(), p.u16()
    if sym_mode != TPM_ALG_CFB:
        raise ValueError("EK: Modus muss CFB sein")
    if p.u16() != TPM_ALG_NULL:   # scheme
        p.u16()
    p.u16()                       # keyBits
    exponent = p.u32() or 65537
    modulus = p.tpm2b()
    return sym_bits, rsa.RSAPublicNumbers(exponent, int.from_bytes(modulus, "big")).public_key()


def make_credential(ek_tpm2b_public: bytes, secret: bytes, ak_name: bytes) -> bytes:
    """Ergebnis im Dateiformat von tpm2_makecredential."""
    if len(secret) > 32:
        raise ValueError("Geheimnis höchstens 32 Byte")
    sym_bits, ek = _ek_params(ek_tpm2b_public)
    seed = os.urandom(32)
    # Seed für den EK verschlüsseln: RSA-OAEP mit SHA-256 und Label "IDENTITY\0"
    enc_seed = ek.encrypt(seed, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), b"IDENTITY\0"))
    sym_key = kdfa(seed, b"STORAGE", ak_name, b"", sym_bits)
    hmac_key = kdfa(seed, b"INTEGRITY", b"", b"", 256)
    plain = struct.pack(">H", len(secret)) + secret          # TPM2B_DIGEST
    enc = Cipher(algorithms.AES(sym_key), CFB(b"\0" * 16)).encryptor()
    enc_identity = enc.update(plain) + enc.finalize()
    integrity = hmac.new(hmac_key, enc_identity + ak_name, hashlib.sha256).digest()
    id_object = struct.pack(">H", len(integrity)) + integrity + enc_identity
    return (struct.pack(">II", MAGIC, VERSION) + struct.pack(">H", len(id_object)) + id_object
            + struct.pack(">H", len(enc_seed)) + enc_seed)
