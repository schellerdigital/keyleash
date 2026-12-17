// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Dateirechte für Geheimnisse: Windows nur SYSTEM und Administratoren, Unix Modus 600.
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Keyleash;

static class Secure
{
    public static void Restrict(string path)
    {
        if (OperatingSystem.IsWindows()) RestrictWindows(path);
        else File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    [SupportedOSPlatform("windows")]
    static void RestrictWindows(string path)
    {
        var fi = new FileInfo(path);
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(true, false);   // keine geerbten Rechte
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        fi.SetAccessControl(acl);
    }

    public static void RestrictDir(string dir)
    {
        if (OperatingSystem.IsWindows()) RestrictDirWindows(dir);
        else File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    [SupportedOSPlatform("windows")]
    static void RestrictDirWindows(string dir)
    {
        var di = new DirectoryInfo(dir);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(acl);
    }
}
