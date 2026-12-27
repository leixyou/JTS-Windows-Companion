using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace JTS.WindowsCompanion.WorkerIpc;

/// <summary>Trusted local launch evidence. Never construct it from a message claimed by the pipe peer.</summary>
public sealed record WindowsProcessIdentity(uint ProcessId, long StartedFileTime, string AccountSid, string ImagePath, string ImageSha256);

[SupportedOSPlatform("windows")]
internal sealed class VerifiedWindowsProcess : IDisposable
{
    internal SafeFileHandle Handle { get; }
    internal WindowsProcessIdentity Identity { get; }
    private readonly FileStream _image;
    internal VerifiedWindowsProcess(uint pid, uint access, WindowsProcessIdentity? expected = null)
    {
        Handle = WindowsIpcNative.OpenProcess(access | 0x00101000, false, pid);
        FileStream? image = null;
        try
        {
            WindowsIpcNative.Require(!Handle.IsInvalid && WindowsIpcNative.WaitForSingleObject(Handle, 0) == 258);
            WindowsIpcNative.Require(WindowsIpcNative.GetProcessTimes(Handle, out var started, out _, out _, out _));
            var path = new StringBuilder(32768); var length = path.Capacity;
            WindowsIpcNative.Require(WindowsIpcNative.QueryImage(Handle, 0, path, ref length));
            var sid = ReadAccount(Handle);
            image = new FileStream(path.ToString(), FileMode.Open, FileAccess.Read, FileShare.Read);
            var hash = Convert.ToHexString(SHA256.HashData(image)).ToLowerInvariant();
            Identity = new WindowsProcessIdentity(pid, started, sid, path.ToString(), hash);
            if (expected is not null && (Identity.ProcessId != expected.ProcessId || Identity.StartedFileTime != expected.StartedFileTime
                || Identity.AccountSid != expected.AccountSid || Identity.ImageSha256 != expected.ImageSha256
                || !string.Equals(Path.GetFullPath(Identity.ImagePath), Path.GetFullPath(expected.ImagePath), StringComparison.OrdinalIgnoreCase)))
                throw new WorkerIpcException();
            _image = image;
        }
        catch { image?.Dispose(); Handle.Dispose(); throw; }
    }
    internal void RequireAlive() => WindowsIpcNative.Require(WindowsIpcNative.WaitForSingleObject(Handle, 0) == 258);
    internal static void ValidateSid(string sid)
    {
        if (new SecurityIdentifier(sid).Value != sid || sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20") throw new WorkerIpcException();
        if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-5-80-", StringComparison.Ordinal)) throw new WorkerIpcException();
    }
    private static string ReadAccount(SafeFileHandle process)
    {
        WindowsIpcNative.Require(WindowsIpcNative.OpenProcessToken(process, 8, out var token));
        using (token)
        {
            WindowsIpcNative.GetTokenInformation(token, 1, IntPtr.Zero, 0, out var length);
            if (length is < 8 or > 65536) throw new WorkerIpcException();
            var buffer = Marshal.AllocHGlobal(length);
            try
            {
                WindowsIpcNative.Require(WindowsIpcNative.GetTokenInformation(token, 1, buffer, length, out _));
                var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
                ValidateSid(sid);
                if (ReadTokenInt32(token, 20) != 0)
                    WindowsIpcNative.Require(IsUnprivilegedMediumServiceToken(token)); // Reject elevated tokens; allow lowered S-1-5-6 service token.
                return sid;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }

    private static readonly HashSet<string> PrivilegedGroups = new(StringComparer.Ordinal)
    { "S-1-5-32-544", "S-1-5-32-547", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551" };

    internal static bool IsUnprivilegedMediumServiceToken(SafeAccessTokenHandle token)
    {
        if (ReadTokenInt32(token, 18) != 1)
            return false;

        var integrityBuf = ReadTokenBuffer(token, 25);
        try
        {
            var integritySid = new SecurityIdentifier(Marshal.ReadIntPtr(integrityBuf)).Value;
            if (!integritySid.EndsWith("-8192", StringComparison.Ordinal)) return false;
        }
        finally { Marshal.FreeHGlobal(integrityBuf); }

        var groupsBuf = ReadTokenBuffer(token, 2, out var groupsSize);
        try
        {
            var count = Marshal.ReadInt32(groupsBuf);
            if (count is < 0 or > 4096 || 8L + count * 16L > groupsSize) return false;
            var hasService = false;
            for (var i = 0; i < count; i++)
            {
                var group = new SecurityIdentifier(Marshal.ReadIntPtr(groupsBuf, 8 + 16 * i)).Value;
                if (PrivilegedGroups.Contains(group)) return false;
                if (string.Equals(group, "S-1-5-6", StringComparison.Ordinal)) hasService = true;
            }
            return hasService;
        }
        finally { Marshal.FreeHGlobal(groupsBuf); }
    }

    internal static int ReadTokenInt32(SafeAccessTokenHandle token, int infoClass)
    {
        var buffer = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            WindowsIpcNative.Require(WindowsIpcNative.GetTokenInformation(token, infoClass, buffer, sizeof(int), out var returned)
                && returned == sizeof(int));
            return Marshal.ReadInt32(buffer);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static IntPtr ReadTokenBuffer(SafeAccessTokenHandle token, int infoClass) => ReadTokenBuffer(token, infoClass, out _);

    private static IntPtr ReadTokenBuffer(SafeAccessTokenHandle token, int infoClass, out int length)
    {
        WindowsIpcNative.GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out length);
        if (length is < 4 or > 1_048_576) throw new WorkerIpcException();
        var buffer = Marshal.AllocHGlobal(length);
        try { WindowsIpcNative.Require(WindowsIpcNative.GetTokenInformation(token, infoClass, buffer, length, out _)); return buffer; }
        catch { Marshal.FreeHGlobal(buffer); throw; }
    }
    public void Dispose() { _image.Dispose(); Handle.Dispose(); }
}
