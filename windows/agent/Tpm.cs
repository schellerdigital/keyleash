// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// TPM-Zugriff über Microsofts TSS.MSR. Windows: TPM-Basisdienste (TBS, eingebauter Resource Manager).
// Entwicklung/Test: swtpm über TCP (KEYLEASH_TPM=swtpm, KEYLEASH_SWTPM=127.0.0.1:2321).
using System.Net.Sockets;
using Tpm2Lib;
using static Keyleash.ErrorText;

namespace Keyleash;

sealed class TpmError(string m) : Exception(m);

static class ErrorText
{
    /// TSS.MSR hängt Details an; für die Ausgabe reicht der TPM-Code ("Error {Policy} was returned for command X").
    public static string Short(Exception e) => e.Message.Split('\n')[0].Trim();
}

/// Rohes TCP zu swtpm (--server type=tcp): Befehl rein, Antwort raus, keine Rahmung.
sealed class SwtpmDevice(string host, int port) : Tpm2Device
{
    TcpClient c;
    NetworkStream s;
    public override void Connect() { c = new TcpClient(host, port); s = c.GetStream(); }
    public override void Close() { s?.Dispose(); c?.Dispose(); }
    public override void DispatchCommand(CommandModifier mod, byte[] cmd, out byte[] resp)
    {
        s.Write(cmd, 0, cmd.Length);
        var head = ReadN(10);
        int size = (head[2] << 24) | (head[3] << 16) | (head[4] << 8) | head[5];
        resp = Wire.Concat(head, ReadN(size - 10));
    }
    byte[] ReadN(int n)
    {
        var b = new byte[n];
        for (int o = 0; o < n;) { int r = s.Read(b, o, n - o); if (r <= 0) throw new TpmError("swtpm: Verbindung beendet"); o += r; }
        return b;
    }
    public override bool HasRM() => false;
}

sealed class Tpm : IDisposable
{
    public readonly Tpm2 T;
    readonly Tpm2Device dev;
    readonly List<TpmHandle> transient = new();

    public Tpm()
    {
        var mode = Config.Get("KEYLEASH_TPM", OperatingSystem.IsWindows() ? "tbs" : "swtpm");
        if (mode == "tbs")
            dev = new TbsDevice();
        else
        {
            var hp = (Config.Get("KEYLEASH_SWTPM", "127.0.0.1:2321")).Split(':');
            dev = new SwtpmDevice(hp[0], int.Parse(hp[1]));
        }
        dev.Connect();
        T = new Tpm2(dev);
        if (dev is SwtpmDevice) FlushLeftovers();   // ohne Resource Manager bleiben Objekte abgebrochener Läufe liegen
    }

    void FlushLeftovers()
    {
        T.GetCapability(Cap.Handles, 0x80000000, 64, out ICapabilitiesUnion caps);
        foreach (var h in ((HandleArray)caps).handle) { try { T.FlushContext(h); } catch { } }
        T.GetCapability(Cap.Handles, 0x03000000, 64, out caps);     // Policy-Sessions
        foreach (var h in ((HandleArray)caps).handle) { try { T.FlushContext(h); } catch { } }
    }

    public void Dispose()
    {
        foreach (var h in transient) { try { T.FlushContext(h); } catch { } }
        T.Dispose();
        try { dev.Close(); } catch { }      // Verbindung freigeben: swtpm bedient nur eine, Anwendungen öffnen mehrfach
    }

    TpmHandle Keep(TpmHandle h) { transient.Add(h); return h; }
    public void Flush(TpmHandle h) { try { T.FlushContext(h); } catch { } transient.Remove(h); }

    // ------------------------------------------------------------ EK ---
    // TCG-Standardvorlage (RSA 2048, „low range“), identisch mit tpm2_createek -G rsa.
    static readonly byte[] EkPolicy = Convert.FromHexString("837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA");

    public static TpmPublic EkTemplate() => new TpmPublic(TpmAlgId.Sha256,
        ObjectAttr.FixedTPM | ObjectAttr.FixedParent | ObjectAttr.SensitiveDataOrigin | ObjectAttr.AdminWithPolicy |
        ObjectAttr.Restricted | ObjectAttr.Decrypt,
        EkPolicy,
        new RsaParms(new SymDefObject(TpmAlgId.Aes, 128, TpmAlgId.Cfb), new NullAsymScheme(), 2048, 0),
        new Tpm2bPublicKeyRsa(new byte[256]));

    public (TpmHandle h, TpmPublic pub) Ek()
    {
        var h = T.CreatePrimary(TpmRh.Endorsement, new SensitiveCreate(), EkTemplate(), null, Array.Empty<PcrSelection>(),
            out TpmPublic pub, out _, out _, out _);
        return (Keep(h), pub);
    }

    /// Policy-Session, die den EK benutzen darf: PolicySecret(Endorsement-Hierarchie)
    public AuthSession EkSession()
    {
        var s = T.StartAuthSessionEx(TpmSe.Policy, TpmAlgId.Sha256);
        T.PolicySecret(TpmRh.Endorsement, s, s.NonceTpm, null, null, 0, out _);
        Keep(s.Handle);
        return s;
    }

    // ------------------------------------------------------------ AK ---
    public static TpmPublic AkTemplate() => new TpmPublic(TpmAlgId.Sha256,
        ObjectAttr.FixedTPM | ObjectAttr.FixedParent | ObjectAttr.SensitiveDataOrigin | ObjectAttr.UserWithAuth |
        ObjectAttr.Restricted | ObjectAttr.Sign,
        null,
        new RsaParms(new SymDefObject(), new SchemeRsassa(TpmAlgId.Sha256), 2048, 0),
        new Tpm2bPublicKeyRsa());

    public (TpmPrivate priv, TpmPublic pub) CreateAk(TpmHandle ek)
    {
        var s = EkSession();
        var priv = T[s].Create(ek, new SensitiveCreate(), AkTemplate(), null, Array.Empty<PcrSelection>(),
            out TpmPublic pub, out _, out _, out _);
        Flush(s.Handle);
        return (priv, pub);
    }

    public TpmHandle LoadUnderEk(TpmHandle ek, TpmPrivate priv, TpmPublic pub)
    {
        var s = EkSession();
        var h = T[s].Load(ek, priv, pub);
        Flush(s.Handle);
        return Keep(h);
    }

    public TpmHandle LoadAk(string sd)
    {
        var (ek, _) = Ek();
        var pub = Wire.ParseTpm2bPublic(File.ReadAllBytes(Path.Combine(sd, "ak.pub")));
        var priv = Wire.ParsePrivate(File.ReadAllBytes(Path.Combine(sd, "ak.priv")));
        return LoadUnderEk(ek, priv, pub);
    }

    // ------------------------------------------------- Speicher-Parent ---
    // Windows verwaltet das Owner-Passwort selbst und gibt es nicht heraus; der persistente
    // Storage Root Key 0x81000001 (von Windows angelegt) ist ohne Passwort nutzbar.
    // Ohne ihn (swtpm, Linux) eine Primärvorlage wie tpm2_createprimary -C o -G rsa.
    public static readonly TpmHandle WindowsSrk = new(0x81000001);

    public static TpmPublic SrkTemplate() => new TpmPublic(TpmAlgId.Sha256,
        ObjectAttr.FixedTPM | ObjectAttr.FixedParent | ObjectAttr.SensitiveDataOrigin | ObjectAttr.UserWithAuth |
        ObjectAttr.Restricted | ObjectAttr.Decrypt,
        null,
        new RsaParms(new SymDefObject(TpmAlgId.Aes, 128, TpmAlgId.Cfb), new NullAsymScheme(), 2048, 0),
        new Tpm2bPublicKeyRsa());

    public (TpmHandle h, string kind) StorageParent(string want = null)
    {
        if (want != "primary")
        {
            try { T._AllowErrors().ReadPublic(WindowsSrk, out _, out _); if (T._LastCommandSucceeded()) return (WindowsSrk, "srk"); }
            catch { }
            if (want == "srk") throw new TpmError("persistenter SRK 0x81000001 fehlt");
        }
        var h = T.CreatePrimary(TpmRh.Owner, new SensitiveCreate(), SrkTemplate(), null, Array.Empty<PcrSelection>(),
            out _, out _, out _, out _);
        return (Keep(h), "primary");
    }

    // ---------------------------------------------------- Maschinenschlüssel ---
    public static TpmPublic MachineKeyTemplate(byte[] policy) => new TpmPublic(TpmAlgId.Sha256,
        // bewusst OHNE UserWithAuth: nur über die Policy (Ticket + Prozessgeheimnis) nutzbar
        ObjectAttr.FixedTPM | ObjectAttr.FixedParent | ObjectAttr.SensitiveDataOrigin | ObjectAttr.Sign,
        policy,
        new RsaParms(new SymDefObject(), new SchemeRsassa(TpmAlgId.Sha256), 2048, 0),
        new Tpm2bPublicKeyRsa());

    /// Schlüssel für Always Encrypted (Spalten-Hauptschlüssel): signieren (Integrität der Spaltenschlüssel)
    /// und entschlüsseln (RSA-OAEP), beides nur über die Policy – also nur mit gültigem Ticket.
    public static TpmPublic AeKeyTemplate(byte[] policy) => new TpmPublic(TpmAlgId.Sha256,
        ObjectAttr.FixedTPM | ObjectAttr.FixedParent | ObjectAttr.SensitiveDataOrigin | ObjectAttr.Sign | ObjectAttr.Decrypt,
        policy,
        new RsaParms(new SymDefObject(), new NullAsymScheme(), 2048, 0),
        new Tpm2bPublicKeyRsa());

    public TpmHandle LoadMachineKey(string sd, string parentKind)
    {
        var (parent, _) = StorageParent(parentKind);
        var pub = Wire.ParseTpm2bPublic(File.ReadAllBytes(Path.Combine(sd, "key.pub")));
        var priv = Wire.ParsePrivate(File.ReadAllBytes(Path.Combine(sd, "key.priv")));
        return Keep(T.Load(parent, priv, pub));
    }

    public TpmHandle LoadKeyFiles(string pubPath, string privPath, string parentKind)
    {
        var (parent, _) = StorageParent(parentKind);
        var pub = Wire.ParseTpm2bPublic(File.ReadAllBytes(pubPath));
        var priv = Wire.ParsePrivate(File.ReadAllBytes(privPath));
        return Keep(T.Load(parent, priv, pub));
    }

    public (byte[] attest, byte[] sig) Quote(TpmHandle ak, byte[] nonce, string pcrs)
    {
        var a = T.Quote(ak, nonce, new SchemeRsassa(TpmAlgId.Sha256), Wire.Pcrs(pcrs), out ISignatureUnion sig);
        return (a.GetTpmRepresentation(), ((SignatureRsassa)sig).sig);
    }

    public TimeInfo Clock() => T.ReadClock();

    // ------------------------------------------------------ Signieren ---
    /// Policy-Session wie im Ticket verlangt. Jede Bedingung prüft das TPM selbst.
    public AuthSession TicketSession(Ticket t, byte[] authzPubModulus)
    {
        // Öffentlicher Schlüssel des Servers, Vorlage wie tpm2_loadexternal (Name = authz_name)
        var authzPub = new TpmPublic(TpmAlgId.Sha256, ObjectAttr.Sign | ObjectAttr.Decrypt | ObjectAttr.UserWithAuth, null,
            new RsaParms(new SymDefObject(), new NullAsymScheme(), 2048, 65537), new Tpm2bPublicKeyRsa(authzPubModulus));
        var ext = Keep(T.LoadExternal(null, authzPub, TpmRh.Owner));
        if (Wire.Hex(authzPub.GetName()) != t.AuthzName)
            throw new TpmError(Config.T("Server-Schlüssel passt nicht zum Ticket", "server key does not match the ticket"));
        var approved = Wire.Unhex(t.ApprovedPolicy);
        var reference = Wire.Unhex(t.PolicyRef);
        var verified = T.VerifySignature(ext, Wire.Sha256(Wire.Concat(approved, reference)),
            new SignatureRsassa(TpmAlgId.Sha256, Wire.Unb64(t.Signature)));
        Flush(ext);

        var s = T.StartAuthSessionEx(TpmSe.Policy, TpmAlgId.Sha256);
        Keep(s.Handle);
        void Step(string label, Action a)
        {
            try { a(); }
            catch (Exception e) { throw new TpmError(Config.T($"TPM verweigert bei '{label}': ", $"TPM refused at '{label}': ") + Short(e)); }
        }
        const ushort OFF_CLOCK = 8, OFF_RESET = 16, OFF_SAFE = 24;
        Step(Config.T("Ablaufzeit (TPM-Uhr)", "expiry (TPM clock)"),
            () => T.PolicyCounterTimer(s, Wire.U64((ulong)t.ExpiryClock), OFF_CLOCK, Eo.UnsignedLe));
        Step(Config.T("Neustart-Grenze", "reboot limit"),
            () => T.PolicyCounterTimer(s, Wire.U32((uint)t.MaxResets), OFF_RESET, t.PinResets ? Eo.Eq : Eo.UnsignedLe));
        if (t.ClockSafe)
            Step(Config.T("Uhr gesichert (safe)", "clock safe"), () => T.PolicyCounterTimer(s, new byte[] { 1 }, OFF_SAFE, Eo.Eq));
        Step(Config.T("Boot-Zustand (PCR)", "boot state (PCR)"), () => T.PolicyPCR(s, null, Wire.Pcrs(t.Pcrs)));
        Step(Config.T("Ticket-Signatur", "ticket signature"),
            () => T.PolicyAuthorize(s, approved, reference, authzPub.GetName(), verified));
        Step(Config.T("Prozessgeheimnis", "process secret"), () => T.PolicyAuthValue(s));
        // Nach PolicyAuthValue muss das Schlüsselgeheimnis in die HMAC der Session (TPM 2.0 Teil 1, 19.6.13).
        // TSS.MSR setzt das intern nur bei eigenen Policy-Bäumen; hier ausdrücklich.
        typeof(AuthSession).GetField("SessIncludesAuth", System.Reflection.BindingFlags.Instance |
            System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic)!.SetValue(s, true);
        return s;
    }
}
