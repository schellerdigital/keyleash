// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// HTTP(S) zum keyleash-Server. Mit KEYLEASH_SERVER_CA gilt nur genau dieses Server-Zertifikat
// (angeheftet, wie beim Linux-Agenten); ohne die Variable die Zertifikatsspeicher des Systems.
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Keyleash;

static class Server
{
    static HttpClient client;

    static HttpClient Client()
    {
        if (client != null) return client;
        var h = new HttpClientHandler();
        var ca = Config.Get("KEYLEASH_SERVER_CA");
        if (!string.IsNullOrEmpty(ca))
        {
            var pinned = X509Certificate2.CreateFromPem(File.ReadAllText(ca));   // nur Zertifikat, ohne Schlüssel
            h.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            {
                if (cert == null) return false;
                if (cert.RawData.AsSpan().SequenceEqual(pinned.RawData)) return true;
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(pinned);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            };
        }
        client = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(20) };
        return client;
    }

    static string Url(string path) => Config.Get("KEYLEASH_SERVER", "http://127.0.0.1:8740").TrimEnd('/') + path;

    public static JsonObject Get(string path)
    {
        var r = Client().GetAsync(Url(path)).GetAwaiter().GetResult();
        return Parse(r);
    }

    public static JsonObject Post(string path, object body)
    {
        // feste Länge statt Chunked-Übertragung: der Server liest Content-Length
        var json = body is JsonNode jn ? jn.ToJsonString() : JsonSerializer.Serialize(body);
        var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        var r = Client().PostAsync(Url(path), content).GetAwaiter().GetResult();
        return Parse(r);
    }

    static JsonObject Parse(HttpResponseMessage r)
    {
        var text = r.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        try { return JsonNode.Parse(text)?.AsObject() ?? new JsonObject(); }
        catch (JsonException) { return new JsonObject { ["error"] = $"HTTP {(int)r.StatusCode}: {text[..Math.Min(200, text.Length)]}" }; }
    }
}

/// Ticket des Servers (Antwort auf /ticket), gespeichert als ticket.json
sealed class Ticket
{
    public string ApprovedPolicy, PolicyRef, Signature, Pcrs, AuthzName;
    public long ExpiryClock, MaxResets, Ttl;
    public bool ClockSafe, PinResets;

    public static Ticket From(JsonObject j) => new()
    {
        ApprovedPolicy = (string)j["approved_policy"], PolicyRef = (string)j["policy_ref"], Signature = (string)j["signature"],
        Pcrs = (string)j["pcrs"], AuthzName = (string)j["authz_name"], ExpiryClock = (long)j["expiry_clock"],
        MaxResets = (long)j["max_resets"], Ttl = (long)j["ttl"], ClockSafe = (bool)j["clock_safe"], PinResets = (bool)j["pin_resets"],
    };
}
