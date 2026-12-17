// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Schlüsselspeicher-Anbieter für SQL Server Always Encrypted:
//   KEYLEASH_TPM     Spalten-Hauptschlüssel im TPM dieses Rechners (Pfad keyleash:NAME)
//   KEYLEASH_REMOTE  Rechner ohne TPM: Schlüssel beim keyleash-Signaturdienst, im NetHSM (Pfad keyleash-remote:ae-NAME)
//
// SQL Server speichert nur verschlüsselte Spaltenschlüssel (CEK). Der Client-Treiber öffnet sie mit dem
// Spalten-Hauptschlüssel (CMK). Hier liegt der CMK im TPM des Anwendungsservers und ist nur mit gültigem
// keyleash-Ticket nutzbar. Weder der Datenbankserver noch ein DBA noch eine gestohlene Sicherung sehen
// Klartext; ein gesperrter Anwendungsserver auch nicht mehr.
//
// Format eines verschlüsselten CEK (Version 1):
//   "KLAE" | 0x01 | u16 Länge | Schlüsselpfad (UTF-8, klein) | u16 Länge | RSA-OAEP-SHA256(CEK) | u16 Länge | Signatur
//   Signatur: RSASSA-SHA256 im TPM über SHA-256 aller Bytes davor. Sie verhindert, dass jemand mit Schreibrechten
//   auf die Datenbank einen eigenen, ihm bekannten CEK unterschiebt (der öffentliche Schlüssel ist ja öffentlich).
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;

namespace Keyleash.SqlAe;

public abstract class KeyleashProviderBase : SqlColumnEncryptionKeyStoreProvider
{
    static readonly byte[] Magic = "KLAE"u8.ToArray();
    const byte Version = 1;

    public abstract string Prefix { get; }
    protected abstract RSA PublicKey(string name);
    protected abstract byte[] SignDigest(string name, byte[] digest);
    protected abstract byte[] DecryptKey(string name, byte[] ciphertext);

    public string KeyName(string masterKeyPath)
    {
        if (masterKeyPath == null || !masterKeyPath.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Schlüsselpfad muss mit '{Prefix}' beginnen: {masterKeyPath}");
        return masterKeyPath[Prefix.Length..].ToLowerInvariant();
    }

    static void CheckAlgorithm(string alg)
    {
        if (!string.Equals(alg, "RSA_OAEP", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Algorithmus '{alg}' nicht unterstützt (nur RSA_OAEP)");
    }

    static void Put(MemoryStream m, byte[] b)
    {
        if (b.Length > ushort.MaxValue) throw new ArgumentException("zu lang");
        m.WriteByte((byte)(b.Length >> 8)); m.WriteByte((byte)b.Length); m.Write(b);
    }

    static byte[] Take(byte[] d, ref int o)
    {
        if (o + 2 > d.Length) throw new CryptographicException("Spaltenschlüssel: Format beschädigt");
        int n = (d[o] << 8) | d[o + 1]; o += 2;
        if (o + n > d.Length) throw new CryptographicException("Spaltenschlüssel: Format beschädigt");
        var r = d[o..(o + n)]; o += n;
        return r;
    }

    public override byte[] EncryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] columnEncryptionKey)
    {
        var name = KeyName(masterKeyPath);
        CheckAlgorithm(encryptionAlgorithm);
        using var rsa = PublicKey(name);
        var ct = rsa.Encrypt(columnEncryptionKey, RSAEncryptionPadding.OaepSHA256);
        var m = new MemoryStream();
        m.Write(Magic); m.WriteByte(Version);
        Put(m, Encoding.UTF8.GetBytes(Prefix + name));
        Put(m, ct);
        var body = m.ToArray();
        var sig = SignDigest(name, SHA256.HashData(body));            // TPM mit Ticket bzw. Signaturdienst
        Put(m, sig);
        return m.ToArray();
    }

    public override byte[] DecryptColumnEncryptionKey(string masterKeyPath, string encryptionAlgorithm, byte[] encryptedColumnEncryptionKey)
    {
        var name = KeyName(masterKeyPath);
        CheckAlgorithm(encryptionAlgorithm);
        var d = encryptedColumnEncryptionKey ?? throw new ArgumentNullException(nameof(encryptedColumnEncryptionKey));
        if (d.Length < 5 || !d.AsSpan(0, 4).SequenceEqual(Magic) || d[4] != Version)
            throw new CryptographicException("Spaltenschlüssel: kein keyleash-Format (Version 1)");
        int o = 5;
        var path = Encoding.UTF8.GetString(Take(d, ref o));
        var ct = Take(d, ref o);
        int bodyLen = o;
        var sig = Take(d, ref o);
        if (o != d.Length) throw new CryptographicException("Spaltenschlüssel: Format beschädigt");
        if (path != Prefix + name)
            throw new CryptographicException($"Spaltenschlüssel gehört zu '{path}', nicht zu '{Prefix + name}'");
        using (var rsa = PublicKey(name))
            if (!rsa.VerifyHash(SHA256.HashData(d.AsSpan(0, bodyLen)), sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new CryptographicException("Spaltenschlüssel: Signatur ungültig – Metadaten in der Datenbank wurden verändert");
        return DecryptKey(name, ct);                                   // TPM mit Ticket bzw. Signaturdienst
    }

    // Nur für Secure Enclaves nötig; keyleash unterstützt sie (noch) nicht.
    public override byte[] SignColumnMasterKeyMetadata(string masterKeyPath, bool allowEnclaveComputations) =>
        throw new NotSupportedException("Secure Enclaves werden nicht unterstützt");

    public override bool VerifyColumnMasterKeyMetadata(string masterKeyPath, bool allowEnclaveComputations, byte[] signature) =>
        throw new NotSupportedException("Secure Enclaves werden nicht unterstützt");
}

/// Spalten-Hauptschlüssel im TPM dieses Rechners, nur mit gültigem Ticket.
public sealed class KeyleashTpmProvider : KeyleashProviderBase
{
    public const string ProviderName = "KEYLEASH_TPM";
    public const string PathPrefix = "keyleash:";
    public override string Prefix => PathPrefix;
    protected override RSA PublicKey(string name) => AeKey.PublicKey(name);
    protected override byte[] SignDigest(string name, byte[] digest) => AeKey.SignDigest(name, digest);
    protected override byte[] DecryptKey(string name, byte[] ct) => AeKey.Decrypt(name, ct);
}

/// Rechner ohne TPM: Schlüssel beim keyleash-Signaturdienst (NetHSM). Jede Nutzung prüft der Server:
/// Anmeldeschlüssel, Absenderadresse, Nonce, Sperre, Betriebsfenster, Menge.
public sealed class KeyleashRemoteProvider : KeyleashProviderBase
{
    public const string ProviderName = "KEYLEASH_REMOTE";
    public const string PathPrefix = "keyleash-remote:";
    public override string Prefix => PathPrefix;
    protected override RSA PublicKey(string name) => RemoteClient.PublicKey(name);
    protected override byte[] SignDigest(string name, byte[] digest) => RemoteClient.Sign(name, digest);
    protected override byte[] DecryptKey(string name, byte[] ct) => RemoteClient.Decrypt(name, ct);
}
