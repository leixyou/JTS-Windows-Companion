using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.UnattendedInstallation;

internal sealed record ExistingAuthorityConfiguration(
    int SchemaVersion,
    Guid EnrollmentId,
    string DeviceId,
    string AuthoritySid,
    string RelayOrigin,
    string WorkerAccountName,
    string WorkerAccountSid,
    string WorkerExecutablePath,
    string DesktopBrokerPipe,
    LanDirectInstallationOptions? LanDirect)
{
    internal const int MaximumBytes = 16384;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static ExistingAuthorityConfiguration Parse(ReadOnlySpan<byte> utf8Bytes)
    {
        try
        {
            if (utf8Bytes.Length is < 1 or > MaximumBytes)
                throw Invalid();
            if (utf8Bytes.Length >= 3 && utf8Bytes[0] == 0xEF && utf8Bytes[1] == 0xBB && utf8Bytes[2] == 0xBF)
                throw Invalid();

            _ = StrictUtf8.GetCharCount(utf8Bytes);
            EnsureNoDuplicateJsonKeys(utf8Bytes);

            using var document = JsonDocument.Parse(utf8Bytes.ToArray(), new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("schemaVersion", out var schemaProp)
                || schemaProp.ValueKind != JsonValueKind.Number
                || !schemaProp.TryGetInt32(out var schemaVersion)
                || schemaVersion is not (1 or 2))
            {
                throw Invalid();
            }

            if (schemaVersion == 1)
                RequireProperties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker");
            else
                RequireProperties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker", "desktopBrokerPipe", "lanDirect");

            if (!RequireBoolean(root, "enabled"))
                throw new UnattendedInstallationException("INSTALL_EXISTING_ROUTE_DISABLED");

            var enrollmentText = RequireString(root, "enrollmentId", 36);
            if (!Guid.TryParseExact(enrollmentText, "D", out var enrollmentId)
                || enrollmentId == Guid.Empty
                || !string.Equals(enrollmentId.ToString("D"), enrollmentText, StringComparison.Ordinal))
            {
                throw Invalid();
            }

            var deviceId = RequireString(root, "deviceId", 64);
            if (!InstallSnapshot.Hash(deviceId))
                throw Invalid();

            var authoritySid = RequireString(root, "authoritySid", 100);
            RequireDedicatedSid(authoritySid);

            var workerElem = root.GetProperty("worker");
            RequireProperties(workerElem, "accountName", "accountSid", "executablePath");
            var workerAccountName = RequireString(workerElem, "accountName", 24);
            var workerAccountSid = RequireString(workerElem, "accountSid", 100);
            var workerExecutablePath = RequireString(workerElem, "executablePath", 240);
            RequireDedicatedSid(workerAccountSid);
            if (string.Equals(workerAccountSid, authoritySid, StringComparison.Ordinal))
                throw Invalid();

            var relayOrigin = RequireString(root, "relayOrigin", 2048);
            _ = InstallSnapshot.Origin(relayOrigin);

            var desktopBrokerPipe = InstallationPublishedContract.DefaultDesktopBrokerPipe;
            LanDirectInstallationOptions? lanDirect = null;
            if (schemaVersion == 2)
            {
                desktopBrokerPipe = RequireString(root, "desktopBrokerPipe", 128);
                if (!IsValidPipeName(desktopBrokerPipe))
                    throw Invalid();
                lanDirect = ParseLanDirect(root.GetProperty("lanDirect"), deviceId);
            }

            return new ExistingAuthorityConfiguration(
                schemaVersion,
                enrollmentId,
                deviceId,
                authoritySid,
                relayOrigin,
                workerAccountName,
                workerAccountSid,
                workerExecutablePath,
                desktopBrokerPipe,
                lanDirect);
        }
        catch (Exception ex) when (ex is not UnattendedInstallationException)
        {
            throw Invalid();
        }
    }

    internal byte[] SerializeUpgradedV2(Uri relayOrigin, LanDirectInstallationOptions? lanDirect, string programDirectory)
    {
        ArgumentNullException.ThrowIfNull(relayOrigin);
        ArgumentException.ThrowIfNullOrWhiteSpace(programDirectory);
        _ = InstallSnapshot.Origin(relayOrigin.AbsoluteUri);
        lanDirect?.Validate();
        if (lanDirect is not null)
        {
            _ = ParseBindAddress(lanDirect.BindAddress);
            foreach (var spki in lanDirect.AdmittedControllerSpkis)
            {
                var spkiDeviceId = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Convert.FromBase64String(spki)));
                if (string.Equals(spkiDeviceId, DeviceId, StringComparison.Ordinal))
                    throw Invalid();
            }
        }

        var expectedAuthority = new LocalAccountIdentity(
            LocalAccountIdentity.AccountName(EnrollmentId, "authority"),
            AuthoritySid,
            EnrollmentId,
            "authority");
        expectedAuthority.Validate();

        var expectedWorkerShortName = LocalAccountIdentity.AccountName(EnrollmentId, "worker");
        if (!string.Equals(WorkerAccountName, @".\" + expectedWorkerShortName, StringComparison.OrdinalIgnoreCase))
            throw Invalid();
        var expectedWorker = new LocalAccountIdentity(expectedWorkerShortName, WorkerAccountSid, EnrollmentId, "worker");
        expectedWorker.Validate();

        object? lanDirectJson = lanDirect is null
            ? null
            : new
            {
                enabled = lanDirect.Enabled,
                bindAddress = lanDirect.BindAddress,
                port = lanDirect.Port,
                allowPublicInterfaces = lanDirect.AllowPublicInterfaces,
                admittedControllerSpkis = lanDirect.AdmittedControllerSpkis,
            };

        var upgraded = new
        {
            schemaVersion = 2,
            enabled = true,
            enrollmentId = EnrollmentId.ToString("D"),
            deviceId = DeviceId,
            authoritySid = AuthoritySid,
            relayOrigin = relayOrigin.AbsoluteUri,
            worker = new
            {
                accountName = @".\" + expectedWorkerShortName,
                accountSid = WorkerAccountSid,
                executablePath = Path.Combine(programDirectory, "JTS.WindowsCompanion.WorkerRunner.exe"),
            },
            desktopBrokerPipe = string.IsNullOrWhiteSpace(DesktopBrokerPipe)
                ? InstallationPublishedContract.DefaultDesktopBrokerPipe
                : DesktopBrokerPipe,
            lanDirect = lanDirectJson,
        };

        return JsonSerializer.SerializeToUtf8Bytes(upgraded);
    }

    private static LanDirectInstallationOptions? ParseLanDirect(JsonElement element, string localCompanionDeviceId)
    {
        if (element.ValueKind == JsonValueKind.Null)
            return null;

        RequireProperties(element, "enabled", "bindAddress", "port", "allowPublicInterfaces", "admittedControllerSpkis");
        var enabled = RequireBoolean(element, "enabled");
        var bindAddressText = RequireString(element, "bindAddress", 64);
        _ = ParseBindAddress(bindAddressText);

        var portProp = element.GetProperty("port");
        if (portProp.ValueKind != JsonValueKind.Number || !portProp.TryGetInt32(out var port) || port is < 1 or > 65535)
            throw Invalid();

        var allowPublic = RequireBoolean(element, "allowPublicInterfaces");
        var spkisProp = element.GetProperty("admittedControllerSpkis");
        if (spkisProp.ValueKind != JsonValueKind.Array || spkisProp.GetArrayLength() > 32)
            throw Invalid();

        var spkis = new List<string>(spkisProp.GetArrayLength());
        var seenDeviceIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in spkisProp.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } spki || !LanDirectInstallationOptions.IsCanonicalP256SpkiBase64(spki))
                throw Invalid();
            var controllerDeviceId = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Convert.FromBase64String(spki)));
            if (string.Equals(controllerDeviceId, localCompanionDeviceId, StringComparison.Ordinal) || !seenDeviceIds.Add(controllerDeviceId))
                throw Invalid();
            spkis.Add(spki);
        }

        var options = new LanDirectInstallationOptions(enabled, bindAddressText, port, allowPublic, spkis.AsReadOnly());
        options.Validate();
        return options;
    }

    private static IPAddress ParseBindAddress(string text)
    {
        if (text.Any(static c => char.IsWhiteSpace(c) || c == '%')
            || (!text.Contains('.', StringComparison.Ordinal) && !text.Contains(':', StringComparison.Ordinal))
            || !IPAddress.TryParse(text, out var address))
        {
            throw Invalid();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (!string.Equals(address.ToString(), text, StringComparison.Ordinal) || IPAddress.Broadcast.Equals(address))
                throw Invalid();
            Span<byte> b = stackalloc byte[4];
            if (!address.TryWriteBytes(b, out var written) || written != 4 || b[0] >= 224)
                throw Invalid();
            return address;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.ScopeId != 0)
                throw Invalid();
            Span<byte> b = stackalloc byte[16];
            if (!address.TryWriteBytes(b, out var written) || written != 16 || b[0] == 0xFF)
                throw Invalid();
            return address;
        }

        throw Invalid();
    }

    private static bool IsValidPipeName(string? pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Length is < 1 or > 128 || pipeName is "." or "..")
            return false;
        return !pipeName.Any(static ch => char.IsControl(ch) || ch is '\\' or '/' or ':');
    }

    private static void RequireDedicatedSid(string sid)
    {
        var parts = sid.Split('-');
        if (parts.Length != 8
            || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            || !parts.Skip(4).All(static p => uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                && string.Equals(n.ToString(CultureInfo.InvariantCulture), p, StringComparison.Ordinal))
            || uint.Parse(parts[7], CultureInfo.InvariantCulture) < 1000)
        {
            throw Invalid();
        }
    }

    private static void RequireProperties(JsonElement element, params string[] names)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw Invalid();
        var remaining = names.ToHashSet(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!remaining.Remove(property.Name))
                throw Invalid();
        }
        if (remaining.Count != 0)
            throw Invalid();
    }

    private static bool RequireBoolean(JsonElement root, string name)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw Invalid();
        return prop.GetBoolean();
    }

    private static string RequireString(JsonElement root, string name, int maxLength)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.String || prop.GetString() is not { } value
            || value.Length is < 1 || value.Length > maxLength || value.Any(char.IsControl))
        {
            throw Invalid();
        }
        return value;
    }

    private static void EnsureNoDuplicateJsonKeys(ReadOnlySpan<byte> utf8Bytes)
    {
        var reader = new Utf8JsonReader(utf8Bytes, new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 8,
        });

        var scopes = new Stack<HashSet<string>?>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    if (scopes.Count == 0) throw Invalid();
                    _ = scopes.Pop();
                    break;
                case JsonTokenType.StartArray:
                    scopes.Push(null);
                    break;
                case JsonTokenType.EndArray:
                    if (scopes.Count == 0) throw Invalid();
                    _ = scopes.Pop();
                    break;
                case JsonTokenType.PropertyName:
                {
                    var set = scopes.Count > 0 ? scopes.Peek() : null;
                    var name = reader.GetString();
                    if (set is null || name is null || name.Contains('\0', StringComparison.Ordinal) || !set.Add(name))
                        throw Invalid();
                    break;
                }
            }
        }
        if (scopes.Count != 0 || reader.BytesConsumed != utf8Bytes.Length)
            throw Invalid();
    }

    private static UnattendedInstallationException Invalid() => new("INSTALL_EXISTING_CONFIGURATION_INVALID");
}

[SupportedOSPlatform("windows")]
internal static class WindowsInstalledUpgrade
{
    private const uint ServiceControlStop = 1;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorServiceNotActive = 1062;
    private const string ProgramFileSddl = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)";

    internal static bool TryReadInstalledConfiguration(out InstalledCompanionConfiguration? configuration)
    {
        configuration = null;
        try
        {
            if (WindowsInstallationPresence.Inspect() != CompanionInstallationPresence.Installed)
                return false;
            if (!WindowsUnattendedInstaller.TryReadInstalledAuthorityExecutablePath(out var authorityExe))
                return false;

            var programDirectory = Path.GetDirectoryName(authorityExe);
            if (string.IsNullOrEmpty(programDirectory))
                return false;

            var dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JTS Terminal", "Companion25");
            var authorityRoot = Path.Combine(dataRoot, "authority");
            var configPath = Path.Combine(authorityRoot, "authority.json");
            var identityPath = Path.Combine(authorityRoot, "identity.sealed");
            InstallJournal.RejectLinks(programDirectory);
            InstallJournal.RejectLinks(configPath);
            InstallJournal.RejectLinks(identityPath);
            if (!File.Exists(configPath) || !File.Exists(identityPath))
                return false;

            byte[] bytes;
            using (var stream = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length is < 1 or > ExistingAuthorityConfiguration.MaximumBytes)
                    return false;
                bytes = new byte[(int)stream.Length];
                stream.ReadExactly(bytes);
            }

            var parsed = ExistingAuthorityConfiguration.Parse(bytes);
            if (!string.Equals(Path.GetFileName(programDirectory.TrimEnd('\\')), parsed.EnrollmentId.ToString("D"), StringComparison.OrdinalIgnoreCase))
                return false;

            var desktopInstalled = IsDesktopServiceInstalled();
            configuration = new InstalledCompanionConfiguration(
                parsed.EnrollmentId,
                parsed.DeviceId,
                parsed.RelayOrigin,
                parsed.SchemaVersion,
                parsed.LanDirect,
                programDirectory,
                desktopInstalled);
            return true;
        }
        catch
        {
            configuration = null;
            return false;
        }
    }

    internal static async Task<InstalledUnattendedSupport> RunAsync(
        string bundleDirectory,
        Uri relayOrigin,
        LanDirectInstallationOptions? lanDirect,
        CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        using var token = WindowsUnattendedInstaller.OpenIdentityForMembershipChecks();
        using var process = Process.GetCurrentProcess();
        if (!Environment.UserInteractive
            || process.SessionId == 0
            || token.IsSystem
            || token.ImpersonationLevel != TokenImpersonationLevel.None
            || !new WindowsPrincipal(token).IsInRole(WindowsBuiltInRole.Administrator))
        {
            throw new UnattendedInstallationException("INSTALL_INTERACTIVE_ELEVATED_ADMIN_REQUIRED");
        }

        // Validate the signed bundle manifest and open verified read leases on all 4 binaries before stopping services.
        using var payload = new InstallationPayload(bundleDirectory);

        var dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JTS Terminal", "Companion25");
        var installLockDir = Path.Combine(dataRoot, ".install");
        InstallJournal.RejectLinks(dataRoot);
        if (!Directory.Exists(installLockDir))
        {
            InstallJournal.RejectLinks(installLockDir);
            WindowsExclusiveDirectory.Create(installLockDir, InstallationPublishedContract.AdminAcl);
        }

        var leasePath = Path.Combine(installLockDir, "setup.lock");
        InstallJournal.RejectLinks(leasePath);
        using var lease = new FileStream(leasePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        var presence = WindowsInstallationPresence.Inspect();
        if (presence == CompanionInstallationPresence.Absent)
            throw new UnattendedInstallationException("INSTALL_NOT_INSTALLED");
        if (presence != CompanionInstallationPresence.Installed)
            throw new UnattendedInstallationException("INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW");

        if (!WindowsUnattendedInstaller.TryReadInstalledAuthorityExecutablePath(out var installedAuthorityExe))
            throw new UnattendedInstallationException("INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW");

        var programDirectory = Path.GetDirectoryName(installedAuthorityExe)
            ?? throw new UnattendedInstallationException("INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW");
        InstallJournal.RejectLinks(programDirectory);

        var expectedProgramRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "JTS Terminal",
            "Companion25");
        if (!Path.GetFullPath(programDirectory).StartsWith(Path.GetFullPath(expectedProgramRoot).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            throw new UnattendedInstallationException("INSTALL_EXISTING_PROGRAM_DIRECTORY_UNTRUSTED");

        var authorityRoot = Path.Combine(dataRoot, "authority");
        var configPath = Path.Combine(authorityRoot, "authority.json");
        var identityPath = Path.Combine(authorityRoot, "identity.sealed");
        InstallJournal.RejectLinks(configPath);
        InstallJournal.RejectLinks(identityPath);

        byte[] existingConfigBytes;
        using (var configStream = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (configStream.Length is < 1 or > ExistingAuthorityConfiguration.MaximumBytes)
                throw new UnattendedInstallationException("INSTALL_EXISTING_CONFIGURATION_INVALID");
            existingConfigBytes = new byte[(int)configStream.Length];
            configStream.ReadExactly(existingConfigBytes);
        }

        var existing = ExistingAuthorityConfiguration.Parse(existingConfigBytes);
        if (!string.Equals(Path.GetFileName(programDirectory.TrimEnd('\\')), existing.EnrollmentId.ToString("D"), StringComparison.OrdinalIgnoreCase))
            throw new UnattendedInstallationException("INSTALL_EXISTING_CONFIGURATION_INVALID");

        _ = WindowsProtectedDataPath.RequireForInstaller(configPath, existing.AuthoritySid);
        _ = WindowsProtectedDataPath.RequireForInstaller(identityPath, existing.AuthoritySid);

        var authorityAccount = new LocalAccountIdentity(
            LocalAccountIdentity.AccountName(existing.EnrollmentId, "authority"),
            existing.AuthoritySid,
            existing.EnrollmentId,
            "authority");
        var workerAccount = new LocalAccountIdentity(
            LocalAccountIdentity.AccountName(existing.EnrollmentId, "worker"),
            existing.WorkerAccountSid,
            existing.EnrollmentId,
            "worker");
        var (authorityDef, workerDef, desktopDef) = InstalledServiceDefinition.Create(
            authorityAccount,
            workerAccount,
            programDirectory,
            existing.EnrollmentId);

        var upgradedConfigBytes = existing.SerializeUpgradedV2(relayOrigin, lanDirect, programDirectory);

        var sharedDir = Path.Combine(dataRoot, "shared");
        InstallJournal.RejectLinks(sharedDir);
        if (!Directory.Exists(sharedDir))
        {
            WindowsExclusiveDirectory.Create(
                sharedDir,
                InstallationPublishedContract.BuildSharedDirectorySddl(authorityAccount.Sid, workerAccount.Sid));
        }

        var workerProfileDir = Path.Combine(dataRoot, "worker-profile");
        InstallJournal.RejectLinks(workerProfileDir);
        if (!Directory.Exists(workerProfileDir))
        {
            WindowsExclusiveDirectory.Create(
                workerProfileDir,
                InstallationPublishedContract.BuildWorkerProfileDirectorySddl(workerAccount.Sid));
        }

        stop.ThrowIfCancellationRequested();
        using var manager = InstallationScmNative.OpenManager(null, null, 3); // SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE
        InstallationScmNative.Require(!manager.IsInvalid, "INSTALL_SERVICE_INSPECTION_UNAVAILABLE");

        using var authorityHandle = InstallationScmNative.OpenService(manager, InstalledServiceDefinition.AuthorityName, InstallationScmNative.AllAccess);
        InstallationScmNative.Require(!authorityHandle.IsInvalid, "INSTALL_SERVICE_INSPECTION_UNAVAILABLE");
        using var workerHandle = InstallationScmNative.OpenService(manager, InstalledServiceDefinition.WorkerName, InstallationScmNative.AllAccess);
        InstallationScmNative.Require(!workerHandle.IsInvalid, "INSTALL_SERVICE_INSPECTION_UNAVAILABLE");

        var desktopHandle = InstallationScmNative.OpenService(manager, InstalledServiceDefinition.DesktopName, InstallationScmNative.AllAccess);
        var desktopExisted = !desktopHandle.IsInvalid;
        if (!desktopExisted)
        {
            var err = Marshal.GetLastWin32Error();
            desktopHandle.Dispose();
            if (err != ErrorServiceDoesNotExist)
                throw new UnattendedInstallationException("INSTALL_SERVICE_INSPECTION_UNAVAILABLE");
        }

        try
        {
            // Stop Authority -> Desktop (if present) -> Worker so all service processes release image handles cleanly.
            await StopAndObserveStoppedAsync(authorityHandle, "AUTHORITY", stop).ConfigureAwait(false);
            if (desktopExisted)
                await StopAndObserveStoppedAsync(desktopHandle, "DESKTOP", stop).ConfigureAwait(false);
            await StopAndObserveStoppedAsync(workerHandle, "WORKER", stop).ConfigureAwait(false);

            // Atomically update all 4 binaries + manifest in ProgramDirectory with trusted O:BA protected ACLs.
            payload.CopyOverwriteAtomically(
                programDirectory,
                ApplyProgramFileAcl,
                static (staging, target) => ReplaceFileWithRetry(staging, target));

            using (WindowsServiceProgramTrust.Open(authorityDef.Executable, CompanionServiceProgram.Authority)) { }
            using (WindowsServiceProgramTrust.Open(workerDef.Executable, CompanionServiceProgram.Worker)) { }
            using (WindowsServiceProgramTrust.Open(desktopDef.Executable, CompanionServiceProgram.Desktop)) { }

            // Create JTSCompanionDesktop25 if upgrading an older 2-service installation, or normalize its configuration.
            if (!desktopExisted)
            {
                desktopHandle = InstallationScmNative.CreateService(
                    manager,
                    desktopDef.Name,
                    desktopDef.DisplayName,
                    InstallationScmNative.AllAccess,
                    0x10,
                    desktopDef.ActiveStartType,
                    1,
                    desktopDef.Command,
                    null,
                    IntPtr.Zero,
                    null,
                    desktopDef.AccountName,
                    IntPtr.Zero);
                if (desktopHandle.IsInvalid)
                {
                    desktopHandle.Dispose();
                    throw new UnattendedInstallationException("INSTALL_SERVICE_CREATE_ONLY_FAILED");
                }
                InstalledServiceSettings.Configure(desktopHandle, desktopDef);
            }
            else
            {
                EnsureDesktopServiceConfigured(desktopHandle, desktopDef);
            }

            InstalledServiceSettings.SetStartType(workerHandle, workerDef.ActiveStartType);
            InstalledServiceSettings.SetStartType(authorityHandle, authorityDef.ActiveStartType);
            InstalledServiceInspection.Validate(workerHandle, workerDef, workerDef.ActiveStartType);
            InstalledServiceInspection.Validate(desktopHandle, desktopDef, desktopDef.ActiveStartType);
            InstalledServiceInspection.Validate(authorityHandle, authorityDef, authorityDef.ActiveStartType);

            // Atomically rewrite authority.json to schemaVersion 2 while preserving identity.sealed and all SQLite stores.
            WriteAuthorityConfigurationAtomically(configPath, upgradedConfigBytes, authorityAccount.Sid);
            _ = WindowsProtectedDataPath.RequireForInstaller(configPath, authorityAccount.Sid);
            _ = WindowsProtectedDataPath.RequireForInstaller(identityPath, authorityAccount.Sid);

            // Restart DesktopService first so its protected broker pipe is ready before AuthorityService opens.
            await StartAndObserveRunningAsync(desktopHandle, "DESKTOP", CancellationToken.None).ConfigureAwait(false);
            await StartAndObserveRunningAsync(authorityHandle, "AUTHORITY", CancellationToken.None).ConfigureAwait(false);
            var desktopAfter = InstalledServiceInspection.State(desktopHandle);
            if (desktopAfter.State != 4 || desktopAfter.Pid == 0)
                throw new UnattendedInstallationException("INSTALL_DESKTOP_STOPPED_PRESERVE_STATE");

            return new InstalledUnattendedSupport(
                existing.EnrollmentId,
                existing.DeviceId,
                relayOrigin.AbsoluteUri,
                PublicEnrollmentJson: null,
                AuthorityExecutablePath: authorityDef.Executable);
        }
        finally
        {
            if (!desktopHandle.IsInvalid)
                desktopHandle.Dispose();
        }
    }

    internal static void WriteAuthorityConfigurationAtomically(string configPath, byte[] utf8Bytes, string authoritySid)
    {
        var stagingPath = configPath + ".upgrade.tmp";
        InstallJournal.RejectLinks(stagingPath);
        InstallJournal.RejectLinks(configPath);
        using (var output = new FileStream(stagingPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            output.Write(utf8Bytes);
            output.Flush(flushToDisk: true);
        }
        ApplyAuthorityFileAcl(stagingPath, authoritySid);
        File.Move(stagingPath, configPath, overwrite: true);
    }

    internal static void ApplyProgramFileAcl(string filePath)
    {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm(ProgramFileSddl);
        new FileInfo(filePath).SetAccessControl(acl);
    }

    internal static void ApplyAuthorityFileAcl(string filePath, string authoritySid)
    {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm($"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{authoritySid})");
        new FileInfo(filePath).SetAccessControl(acl);
    }

    private static void ReplaceFileWithRetry(string stagingPath, string targetPath)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                File.Move(stagingPath, targetPath, overwrite: true);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                Thread.Sleep(100);
            }
        }
    }

    private static void EnsureDesktopServiceConfigured(InstallationServiceHandle desktopHandle, InstalledServiceDefinition desktopDef)
    {
        try
        {
            InstalledServiceInspection.Validate(desktopHandle, desktopDef, desktopDef.ActiveStartType);
            return;
        }
        catch (UnattendedInstallationException)
        {
        }

        InstallationScmNative.Require(InstallationScmNative.ChangeConfiguration(
            desktopHandle,
            0x10,
            desktopDef.ActiveStartType,
            1,
            desktopDef.Command,
            "",
            IntPtr.Zero,
            "",
            desktopDef.AccountName,
            IntPtr.Zero,
            desktopDef.DisplayName));
        InstalledServiceSettings.Configure(desktopHandle, desktopDef);
    }

    private static async Task StopAndObserveStoppedAsync(
        InstallationServiceHandle handle,
        string roleToken,
        CancellationToken cancellationToken)
    {
        var initial = InstalledServiceInspection.State(handle);
        if (initial.State == 1 && initial.Pid == 0)
            return;

        if (initial.State != 3) // Not already SERVICE_STOP_PENDING
        {
            var stopped = await Task.Run(() => InstallationScmNative.ControlService(handle, ServiceControlStop, out _)).ConfigureAwait(false);
            if (!stopped)
            {
                var err = Marshal.GetLastWin32Error();
                if (err != ErrorServiceNotActive)
                    throw new UnattendedInstallationException($"INSTALL_{roleToken}_STOP_FAILED_PRESERVE_STATE");
            }
        }

        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(35))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = InstalledServiceInspection.State(handle);
            if (state.State == 1 && state.Pid == 0)
                return;
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        throw new UnattendedInstallationException($"INSTALL_{roleToken}_STOP_TIMEOUT_PRESERVE_STATE");
    }

    private static async Task StartAndObserveRunningAsync(
        InstallationServiceHandle handle,
        string roleToken,
        CancellationToken cancellationToken)
    {
        var initial = InstalledServiceInspection.State(handle);
        if (initial.State == 4 && initial.Pid != 0)
            return;

        var started = await Task.Run(() => InstallationScmNative.StartService(handle, 0, IntPtr.Zero)).ConfigureAwait(false);
        if (!started)
            throw new UnattendedInstallationException($"INSTALL_{roleToken}_START_FAILED_PRESERVE_STATE");

        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(35))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = InstalledServiceInspection.State(handle);
            if (state.State == 4 && state.Pid != 0)
                return;
            if (state.State != 2)
                throw new UnattendedInstallationException($"INSTALL_{roleToken}_STOPPED_PRESERVE_STATE");
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        throw new UnattendedInstallationException($"INSTALL_{roleToken}_START_TIMEOUT_PRESERVE_STATE");
    }

    private static bool IsDesktopServiceInstalled()
    {
        using var manager = InstallationScmNative.OpenManager(null, null, 1);
        if (manager.IsInvalid)
            return false;
        using var service = InstallationScmNative.OpenService(manager, InstalledServiceDefinition.DesktopName, 4);
        return !service.IsInvalid;
    }
}
