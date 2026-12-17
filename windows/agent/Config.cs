// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Einstellungen: Umgebungsvariablen vor Datei. Datei: %ProgramData%\keyleash\agent.env (Windows)
// bzw. KEYLEASH_ENV. Gleiche Namen wie beim Linux-Agenten.
using System.Text;

namespace Keyleash;

static class Config
{
    static readonly Dictionary<string, string> file = new();

    public static string BaseDir =>
        Environment.GetEnvironmentVariable("KEYLEASH_HOME") ??
        (OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "keyleash")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".keyleash"));

    public static void Load()
    {
        var path = Environment.GetEnvironmentVariable("KEYLEASH_ENV") ?? Path.Combine(BaseDir, "agent.env");
        if (!File.Exists(path)) return;
        foreach (var raw in File.ReadAllLines(path, Encoding.UTF8))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || !line.Contains('=')) continue;
            var i = line.IndexOf('=');
            var v = line[(i + 1)..];
            var hash = v.IndexOf(" #", StringComparison.Ordinal);
            if (hash >= 0) v = v[..hash];
            file[line[..i].Trim()] = v.Trim().Trim('"');
        }
    }

    public static string Get(string name, string def = null) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } e ? e : file.TryGetValue(name, out var f) && f.Length > 0 ? f : def;

    public static bool En => (Get("KEYLEASH_LANG", "de") ?? "de").StartsWith("en");
    public static string T(string de, string en) => En ? en : de;

    public static string StateDir
    {
        get
        {
            var d = Get("KEYLEASH_AGENT_STATE") ?? Path.Combine(BaseDir, "agent");
            Directory.CreateDirectory(d);
            return d;
        }
    }

    public static string HostId => Get("KEYLEASH_HOST_ID") ?? Environment.MachineName.ToLowerInvariant();
}
