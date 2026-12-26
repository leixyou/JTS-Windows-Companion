using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace JTS.WindowsCompanion.UnattendedInstallation;

/// <summary>
/// Scoped activation of already-held privileges on the elevated installer process token, restoring prior state in finally.
/// Windows seclogon (CreateProcessWithTokenW) opens the caller's process token directly rather than an impersonation thread token,
/// and userenv (LoadUserProfileW / UnloadUserProfile) performs its own internal ImpersonateLoggedOnUser RPC dance.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class ProvisioningPrivileges
{
    private static readonly object PrivilegeGate = new();

    internal static T Run<T>(Func<T> operation, params string[] names)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(names);

        using var identity = WindowsIdentity.GetCurrent();
        if (identity.IsSystem
            || identity.ImpersonationLevel != TokenImpersonationLevel.None
            || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            throw new UnattendedInstallationException("PROVISION_ELEVATED_INSTALLER_REQUIRED");
        }

        lock (PrivilegeGate)
        {
            // TOKEN_QUERY (0x0008) | TOKEN_ADJUST_PRIVILEGES (0x0020) = 0x0028.
            ProvisioningNative.Require(
                ProvisioningNative.OpenProcessToken(ProvisioningNative.GetCurrentProcess(), 0x0028, out var processToken));
            using (processToken)
            {
                using var elevation = ProvisioningToken.Read(processToken, 20);
                if (Marshal.ReadInt32(elevation.Pointer) == 0)
                    throw new UnattendedInstallationException("PROVISION_ELEVATED_INSTALLER_REQUIRED");

                return EnableAndRestoreOnToken(processToken, names, operation);
            }
        }
    }

    internal static T EnableAndRestoreOnToken<T>(SafeAccessTokenHandle token, IReadOnlyList<string> names, Func<T> operation)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(operation);

        if (names.Count == 0)
            return operation();

        var restore = new Stack<ProvisioningNative.TokenPrivilege>(names.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var name in names)
            {
                if (!seen.Add(name))
                    continue;

                ProvisioningNative.Require(
                    ProvisioningNative.LookupPrivilegeValue(null, name, out var luid),
                    "PROVISION_INSTALLER_PRIVILEGE_REQUIRED");
                var enable = new ProvisioningNative.TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 };
                using var previousBuffer = new NativeBuffer(Marshal.SizeOf<ProvisioningNative.TokenPrivilege>());
                using var returnedBuffer = new NativeBuffer(sizeof(uint));
                var success = ProvisioningNative.AdjustTokenPrivileges(
                    token,
                    false,
                    ref enable,
                    (uint)previousBuffer.Length,
                    previousBuffer.Pointer,
                    returnedBuffer.Pointer);
                if (!success || Marshal.GetLastPInvokeError() != 0)
                    throw new UnattendedInstallationException("PROVISION_INSTALLER_PRIVILEGE_REQUIRED");

                var previous = Marshal.PtrToStructure<ProvisioningNative.TokenPrivilege>(previousBuffer.Pointer);
                if (previous.Count == 1)
                    restore.Push(previous);
            }

            // Deliberately synchronous: scoped process-token privileges never straddle an await.
            return operation();
        }
        finally
        {
            while (restore.TryPop(out var previous))
            {
                _ = ProvisioningNative.AdjustTokenPrivileges(
                    token,
                    false,
                    ref previous,
                    0,
                    IntPtr.Zero,
                    IntPtr.Zero);
            }
        }
    }
}
