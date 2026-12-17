// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Byte-Formate, die der keyleash-Server erwartet (dieselben wie bei tpm2-tools):
// TPM2B_PUBLIC mit Größenpräfix, rohe TPMS_ATTEST, Credential-Datei von tpm2_makecredential.
using System.Security.Cryptography;
using System.Text;
using Tpm2Lib;

namespace Keyleash;

static class Wire
{
    public static byte[] Tpm2bPublic(TpmPublic p)
    {
        var t = p.GetTpmRepresentation();
        return Concat(U16((ushort)t.Length), t);
    }

    public static TpmPublic ParseTpm2bPublic(byte[] b)
    {
        int n = (b[0] << 8) | b[1];
        var m = new Marshaller(b[2..(2 + n)]);
        return m.Get<TpmPublic>();
    }

    public static byte[] Private(TpmPrivate p) => p.GetTpmRepresentation();   // TPM2B_PRIVATE
    public static TpmPrivate ParsePrivate(byte[] b) => new Marshaller(b).Get<TpmPrivate>();

    /// tpm2_makecredential -o: 0xBADCC0DE, Version 1, TPM2B_ID_OBJECT, TPM2B_ENCRYPTED_SECRET
    public static (IdObject id, byte[] secret) ParseCredential(byte[] b)
    {
        if (b.Length < 12 || b[0] != 0xBA || b[1] != 0xDC || b[2] != 0xC0 || b[3] != 0xDE)
            throw new Exception("credential: magic");
        int o = 8;
        int n1 = (b[o] << 8) | b[o + 1]; o += 2;
        var idBytes = b[o..(o + n1)]; o += n1;
        int n2 = (b[o] << 8) | b[o + 1]; o += 2;
        var secret = b[o..(o + n2)];
        // TPMS_ID_OBJECT ohne äußeres TPM2B: integrityHMAC (TPM2B) + encIdentity (Rest)
        int h = (idBytes[0] << 8) | idBytes[1];
        var hmac = idBytes[2..(2 + h)];
        var enc = idBytes[(2 + h)..];
        return (new IdObject(hmac, enc), secret);
    }

    public static byte[] Sha256(byte[] d) => SHA256.HashData(d);
    public static byte[] U16(ushort v) => new[] { (byte)(v >> 8), (byte)v };
    public static byte[] U32(uint v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    public static byte[] U64(ulong v) => Concat(U32((uint)(v >> 32)), U32((uint)v));
    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(x => x).ToArray();
    public static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    public static byte[] Unhex(string s) => Convert.FromHexString(s);
    public static string B64(byte[] b) => Convert.ToBase64String(b);
    public static byte[] Unb64(string s) => Convert.FromBase64String(s);

    /// Wie lib/kl/tpmstruct.py: policy_ref_for(host) = sha256("keyleash/v1/" + host)
    public static byte[] PolicyRef(string host) => Sha256(Encoding.UTF8.GetBytes("keyleash/v1/" + host));

    const uint CC_POLICY_AUTHORIZE = 0x16A, CC_POLICY_AUTH_VALUE = 0x16B;

    /// authPolicy des Maschinenschlüssels: PolicyAuthorize(Server, policyRef) + PolicyAuthValue
    public static byte[] KeyPolicy(byte[] authzName, byte[] policyRef)
    {
        var d = new byte[32];
        d = Sha256(Concat(d, U32(CC_POLICY_AUTHORIZE), authzName));
        d = Sha256(Concat(d, policyRef));
        return Sha256(Concat(d, U32(CC_POLICY_AUTH_VALUE)));
    }

    /// PCR-Liste "sha256:7,16" -> Auswahl
    public static PcrSelection[] Pcrs(string spec)
    {
        var parts = spec.Split(':');
        if (parts[0] != "sha256") throw new Exception("nur sha256");
        var idx = parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries).Select(uint.Parse).ToArray();
        return new[] { new PcrSelection(TpmAlgId.Sha256, idx, 24) };   // 24 PCRs = 3 Byte Bitmap
    }
}
