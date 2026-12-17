// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// keyleash-sqlae: SQL Server Always Encrypted mit dem Spalten-Hauptschlüssel im TPM (Anbieter KEYLEASH_TPM)
// oder, auf Rechnern ohne TPM, beim keyleash-Signaturdienst im NetHSM (Anbieter KEYLEASH_REMOTE).
//
//   keyleash-sqlae remote-init --host NAME   (ohne TPM) Anmeldeschlüssel erzeugen, öffentlichen Teil ausgeben
//   keyleash-sqlae setup --cmk NAME          CMK/CEK in der Datenbank anlegen, Demotabelle dbo.Kunden (TPM)
//   keyleash-sqlae setup --remote ae-NAME    dasselbe mit dem Schlüssel im NetHSM (ohne TPM)
//   keyleash-sqlae add NAME IBAN [NOTIZ]   Zeile einfügen (verschlüsselt der Treiber, Schlüssel nur mit Ticket)
//   keyleash-sqlae list                  lesen wie die Anwendung (Klartext nur mit Ticket)
//   keyleash-sqlae raw                   lesen wie ein DBA / eine gestohlene Sicherung (nur Chiffrat)
//   keyleash-sqlae watch-init [--host NAME]  Code-Prüfung: Schlüssel des Wächters (öffentlichen Teil am Server eintragen)
//   keyleash-sqlae watch --paths DIR[;DIR]   Code-Prüfung: Code-Dateien laufend an den Server melden (als SYSTEM)
//   keyleash-sqlae watch --service ...       dasselbe als Windows-Dienst (Einrichtung: install-watch-service.ps1)
//   keyleash-sqlae selftest [--cmk NAME | --remote ae-NAME]   Spaltenschlüssel ver- und entschlüsseln (ohne Datenbank)
//
// Verbindung: KEYLEASH_SQL (ADO.NET-Verbindungszeichenfolge), z. B.
//   Server=sqlserver.kldemolab.intra;Database=keyleash_demo;Integrated Security=true;Encrypt=true
// Zwischenspeicher für geöffnete Spaltenschlüssel: KEYLEASH_AE_CACHE_S (Standard 0 = jede Abfrage fragt das TPM).
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace Keyleash.SqlAe;

static class Program
{
    static readonly Regex NameRe = new("^[a-z0-9][a-z0-9_-]{0,31}$");

    static int Main(string[] args)
    {
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch (IOException) { }   // als Dienst: keine Konsole
        Config.Load();
        var cmd = args.Length > 0 ? args[0] : "help";
        string Opt(string n) { var i = Array.IndexOf(args, n); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        try
        {
            SqlConnection.RegisterColumnEncryptionKeyStoreProviders(new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>
            {
                [KeyleashTpmProvider.ProviderName] = new KeyleashTpmProvider(),
                [KeyleashRemoteProvider.ProviderName] = new KeyleashRemoteProvider(),
            });
            SqlConnection.ColumnEncryptionKeyCacheTtl = TimeSpan.FromSeconds(int.Parse(Config.Get("KEYLEASH_AE_CACHE_S", "0")));
            switch (cmd)
            {
                case "remote-init": return RemoteClient.Init(Opt("--host"));
                case "watch-init": return Watcher.Init(Opt("--host"));
                case "watch" when Array.IndexOf(args, "--service") >= 0:
                    return WatchService.RunAsService(Opt("--paths"), Opt("--host"),
                                                     int.TryParse(Opt("--interval"), out var siv) ? Math.Max(2, siv) : 30);
                case "watch":
                    return Watcher.Run(Opt("--paths"), Opt("--host"), int.TryParse(Opt("--interval"), out var iv) ? Math.Max(2, iv) : 10,
                                       Array.IndexOf(args, "--once") >= 0);
                case "setup":
                    return Opt("--remote") is string rp ? Setup(rp, new KeyleashRemoteProvider(), KeyleashRemoteProvider.ProviderName)
                                                        : Setup(Opt("--cmk") ?? "cmk1", new KeyleashTpmProvider(), KeyleashTpmProvider.ProviderName);
                case "add":
                    if (args.Length < 3) return Usage();
                    return Add(args[1], args[2], args.Length > 3 ? args[3] : null);
                case "list": return List(decrypt: true);
                case "raw": return List(decrypt: false);
                case "selftest":
                {
                    KeyleashProviderBase p = Opt("--remote") != null ? new KeyleashRemoteProvider() : new KeyleashTpmProvider();
                    var path = p.Prefix + (Opt("--remote") ?? Opt("--cmk") ?? "cmk1");
                    var cek = RandomNumberGenerator.GetBytes(32);
                    var enc = p.EncryptColumnEncryptionKey(path, "RSA_OAEP", cek);
                    var dec = p.DecryptColumnEncryptionKey(path, "RSA_OAEP", enc);
                    if (!dec.SequenceEqual(cek)) { Console.WriteLine("selftest FALSCH: Klartext weicht ab"); return 1; }
                    // Unterschieben: fremder CEK, mit dem öffentlichen Schlüssel verschlüsselt, alte Signatur
                    var forged = (byte[])enc.Clone();
                    forged[5 + 2 + System.Text.Encoding.UTF8.GetByteCount(path.ToLowerInvariant()) + 2 + 10] ^= 0x01;   // im Chiffrat
                    try { p.DecryptColumnEncryptionKey(path, "RSA_OAEP", forged); Console.WriteLine("selftest FALSCH: Manipulation nicht erkannt"); return 1; }
                    catch (CryptographicException e) when (e.Message.Contains("Signatur")) { }
                    Console.WriteLine(p is KeyleashTpmProvider ? "selftest ok (Ver-/Entschlüsseln im TPM, Manipulation erkannt)"
                                                               : "selftest ok (Ver-/Entschlüsseln über den Signaturdienst, Manipulation erkannt)");
                    return 0;
                }
                default: return Usage();
            }
        }
        catch (Exception e)
        {
            // Der Treiber verpackt Fehler des Anbieters; die innerste Meldung ist die aussagekräftige.
            var inner = e; while (inner.InnerException != null) inner = inner.InnerException;
            Agent.Bad(ErrorText.Short(inner));
            if (Config.Get("KEYLEASH_DEBUG") == "1") Console.Error.WriteLine(e);
            return 1;
        }
    }

    static string ConnStr(bool encrypted, string database = null)
    {
        var cs = Config.Get("KEYLEASH_SQL") ?? throw new Exception(Config.T("KEYLEASH_SQL fehlt (Verbindungszeichenfolge)", "KEYLEASH_SQL missing (connection string)"));
        var b = new SqlConnectionStringBuilder(cs)
        {
            ColumnEncryptionSetting = encrypted ? SqlConnectionColumnEncryptionSetting.Enabled : SqlConnectionColumnEncryptionSetting.Disabled,
        };
        if (database != null) b.InitialCatalog = database;
        return b.ConnectionString;
    }

    static void Exec(SqlConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    static object Scalar(SqlConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    // ------------------------------------------------------------ setup ---
    static int Setup(string cmk, KeyleashProviderBase provider, string providerName)
    {
        if (!NameRe.IsMatch(cmk)) throw new Exception(Config.T("ungültiger Schlüsselname", "invalid key name"));
        bool tpm = provider is KeyleashTpmProvider;
        if (tpm && !AeKey.Exists(cmk))
            throw new Exception(Config.T($"Schlüssel '{cmk}' fehlt im TPM – zuerst: keyleash-agent ae-key {cmk}",
                                         $"key '{cmk}' missing in the TPM – first: keyleash-agent ae-key {cmk}"));
        var db = new SqlConnectionStringBuilder(Config.Get("KEYLEASH_SQL") ?? "").InitialCatalog;
        if (string.IsNullOrEmpty(db) || !Regex.IsMatch(db, "^[A-Za-z0-9_]{1,64}$"))
            throw new Exception(Config.T("Database=… in KEYLEASH_SQL angeben (Buchstaben, Ziffern, _)", "set Database=… in KEYLEASH_SQL (letters, digits, _)"));

        using (var m = new SqlConnection(ConnStr(false, "master")))
        {
            m.Open();
            if (Scalar(m, $"SELECT DB_ID(N'{db}')") is DBNull)
            {
                Exec(m, $"CREATE DATABASE [{db}]");
                Agent.Ok(Config.T("Datenbank angelegt: ", "database created: ") + db);
            }
        }

        string cmkName = "KL_CMK_" + cmk.Replace('-', '_'), cekName = "KL_CEK_" + cmk.Replace('-', '_');
        var path = provider.Prefix + cmk;
        var where = tpm ? Config.T("bleibt im TPM", "stays in the TPM") : Config.T("bleibt im NetHSM des keyleash-Servers", "stays in the keyleash server's NetHSM");
        using var c = new SqlConnection(ConnStr(false));
        c.Open();
        if ((int)Scalar(c, $"SELECT COUNT(*) FROM sys.column_master_keys WHERE name = N'{cmkName}'") == 0)
        {
            Exec(c, $"CREATE COLUMN MASTER KEY [{cmkName}] WITH (KEY_STORE_PROVIDER_NAME = N'{providerName}', KEY_PATH = N'{path}')");
            Agent.Ok(Config.T($"Spalten-Hauptschlüssel angemeldet: {cmkName} → {path} (Schlüssel {where})",
                              $"column master key registered: {cmkName} → {path} (key {where})"));
        }
        else Agent.Info(Config.T("Spalten-Hauptschlüssel vorhanden: ", "column master key present: ") + cmkName);

        if ((int)Scalar(c, $"SELECT COUNT(*) FROM sys.column_encryption_keys WHERE name = N'{cekName}'") == 0)
        {
            var cek = RandomNumberGenerator.GetBytes(32);
            var enc = provider.EncryptColumnEncryptionKey(path, "RSA_OAEP", cek);
            CryptographicOperations.ZeroMemory(cek);
            Exec(c, $"CREATE COLUMN ENCRYPTION KEY [{cekName}] WITH VALUES (COLUMN_MASTER_KEY = [{cmkName}], " +
                    $"ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{Convert.ToHexString(enc)})");
            Agent.Ok(Config.T($"Spaltenschlüssel erzeugt, verschlüsselt und signiert ({(tpm ? "TPM" : "NetHSM")}): {cekName}",
                              $"column encryption key generated, encrypted and signed ({(tpm ? "TPM" : "NetHSM")}): {cekName}"));
        }
        else Agent.Info(Config.T("Spaltenschlüssel vorhanden: ", "column encryption key present: ") + cekName);

        if (Scalar(c, "SELECT OBJECT_ID(N'dbo.Kunden')") is DBNull)
        {
            var enc = $"ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = [{cekName}], ENCRYPTION_TYPE = RANDOMIZED, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')";
            Exec(c, "CREATE TABLE dbo.Kunden (Id int IDENTITY PRIMARY KEY, Name nvarchar(100) NOT NULL, " +
                    $"IBAN nvarchar(34) {enc} NOT NULL, Notiz nvarchar(200) {enc} NULL)");
            Agent.Ok(Config.T("Tabelle dbo.Kunden angelegt (IBAN und Notiz verschlüsselt)", "table dbo.Kunden created (IBAN and Notiz encrypted)"));
        }
        else Agent.Info(Config.T("Tabelle dbo.Kunden vorhanden", "table dbo.Kunden present"));
        return 0;
    }

    // ------------------------------------------------------------ Daten ---
    /// Vorab prüfen, ob das TPM die Spaltenschlüssel öffnet. Scheitert der Anbieter erst mitten in einer Abfrage,
    /// meldet der Treiber nur eine Zeitüberschreitung (geschlossen bleibt es trotzdem). So gibt es eine klare Meldung.
    static void Probe()
    {
        using var c = new SqlConnection(ConnStr(false));
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT k.key_path, v.encryption_algorithm_name, v.encrypted_value FROM sys.column_encryption_key_values v " +
                          "JOIN sys.column_master_keys k ON k.column_master_key_id = v.column_master_key_id " +
                          $"WHERE k.key_store_provider_name IN (N'{KeyleashTpmProvider.ProviderName}', N'{KeyleashRemoteProvider.ProviderName}')";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            KeyleashProviderBase p = r.GetString(0).StartsWith(KeyleashRemoteProvider.PathPrefix, StringComparison.OrdinalIgnoreCase)
                ? new KeyleashRemoteProvider() : new KeyleashTpmProvider();
            try { CryptographicOperations.ZeroMemory(p.DecryptColumnEncryptionKey(r.GetString(0), r.GetString(1), (byte[])r[2])); }
            catch (Exception e)
            {
                throw new Exception(Config.T($"Spaltenschlüssel ({r.GetString(0)}) lässt sich nicht öffnen – ", $"column key ({r.GetString(0)}) cannot be opened – ") +
                                    ErrorText.Short(e));
            }
        }
    }

    static int Add(string name, string iban, string note)
    {
        Probe();
        using var c = new SqlConnection(ConnStr(true));
        c.Open();
        using var cmd = c.CreateCommand();
        // Parameter sind Pflicht: der Treiber verschlüsselt sie vor dem Senden.
        cmd.CommandText = "INSERT INTO dbo.Kunden (Name, IBAN, Notiz) VALUES (@n, @i, @x)";
        cmd.Parameters.Add(new SqlParameter("@n", System.Data.SqlDbType.NVarChar, 100) { Value = name });
        cmd.Parameters.Add(new SqlParameter("@i", System.Data.SqlDbType.NVarChar, 34) { Value = iban });
        cmd.Parameters.Add(new SqlParameter("@x", System.Data.SqlDbType.NVarChar, 200) { Value = (object)note ?? DBNull.Value });
        cmd.ExecuteNonQuery();
        Agent.Ok(Config.T("eingefügt (IBAN verschlüsselt übertragen und gespeichert): ", "inserted (IBAN sent and stored encrypted): ") + name);
        return 0;
    }

    static int List(bool decrypt)
    {
        if (decrypt) Probe();
        using var c = new SqlConnection(ConnStr(decrypt));
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT Id, Name, IBAN, Notiz FROM dbo.Kunden ORDER BY Id";
        using var r = cmd.ExecuteReader();
        int n = 0;
        while (r.Read())
        {
            string Col(int i) => r.IsDBNull(i) ? "–" : r.GetValue(i) is byte[] b ? "0x" + Convert.ToHexString(b)[..Math.Min(32, b.Length * 2)] + "…" : r.GetValue(i).ToString();
            Console.WriteLine($"  {r.GetInt32(0),3}  {r.GetString(1),-20}  {Col(2),-36}  {Col(3)}");
            n++;
        }
        if (n == 0) Agent.Info(Config.T("keine Zeilen", "no rows"));
        return 0;
    }

    static int Usage()
    {
        Console.WriteLine("keyleash-sqlae remote-init --host NAME | watch-init | watch [--service] --paths DIR[;DIR] [--interval S] [--once] | setup [--cmk NAME | --remote ae-NAME] | add NAME IBAN [NOTE] | list | raw | selftest [--cmk NAME | --remote ae-NAME]");
        return 2;
    }
}
