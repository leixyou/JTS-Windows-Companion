using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace JTS.WindowsCompanion.Pairing;

/// <summary>Preflight for an authority-owned state file and its SQLite/lease companions. Never changes ACLs.</summary>
public static class WindowsProtectedDataPath
{
    public static string Require(string path, string expectedAccountSid)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows authority storage is required.");
        var full = WindowsIdentityAccess.Require(path, expectedAccountSid);
        foreach (var suffix in new[] { "-wal", "-shm" }) WindowsIdentityAccess.Require(full + suffix, expectedAccountSid);
        return full;
    }

    /// <summary>
    /// Elevated non-SYSTEM Administrator installer/upgrader preflight for an authority-owned state path and its SQLite/lease
    /// companions when inspecting or atomically rewriting configuration on behalf of <paramref name="authorityAccountSid"/>.
    /// </summary>
    public static string RequireForInstaller(string path, string authorityAccountSid)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows authority storage is required.");
        return RequireForInstaller(path, authorityAccountSid, isElevatedNonSystemAdmin: null, readDescriptor: null);
    }

    [SupportedOSPlatform("windows")]
    internal static string RequireForInstaller(
        string path,
        string authorityAccountSid,
        Func<WindowsIdentity, bool>? isElevatedNonSystemAdmin,
        Func<FileSystemInfo, RawSecurityDescriptor>? readDescriptor = null)
    {
        var full = WindowsIdentityAccess.RequireForInstaller(path, authorityAccountSid, isElevatedNonSystemAdmin, readDescriptor);
        foreach (var suffix in new[] { "-wal", "-shm" })
            _ = WindowsIdentityAccess.RequireForInstaller(full + suffix, authorityAccountSid, isElevatedNonSystemAdmin, readDescriptor);
        return full;
    }
}
