using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace JTS.WindowsCompanion.Pairing.Tests;

public sealed class IdentityPolicyTests
{
    private const string Authority = "S-1-5-21-111-222-333-1001", Worker = "S-1-5-21-111-222-333-1002";
    [Fact]
    public void OnlyExactDedicatedAccountCanLoadIdentity()
    {
        IdentityAccessPolicy.Account(Authority, Authority);
        Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Account(Authority, Worker));
    }
    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-19")]
    [InlineData("S-1-5-20")]
    [InlineData("S-1-5-21-111-222-333-500")]
    [InlineData("S-1-5-21-0111-222-333-1001")]
    [InlineData("S-1-5-21-111-222-333--1001")]
    [InlineData("S-1-5-21-111-222-333-4294967296")]
    public void BuiltinOrNoncanonicalAccountsAreRejected(string sid)
        => Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Account(sid, sid));

    [Fact]
    public void PrivateDirectoryRequiresProtectedAclAndNoWorkerReadOrInheritedAccess()
    {
        var allowed = new IdentitySecurityFacts(Authority, true,
            [new(Authority, 0x1f01ff, true, false), new(IdentityAccessPolicy.SystemSid, 0x1f01ff, true, false)]);
        IdentityAccessPolicy.Object(allowed, Authority, true, true);
        Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Object(allowed with { Protected = false }, Authority, true, true));
        Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Object(allowed with { Owner = Worker }, Authority, true, true));
        foreach (var inheritOnly in new[] { false, true })
            Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Object(allowed with
            { Entries = [.. allowed.Entries, new(Worker, 1, true, inheritOnly)] }, Authority, true, true));
        IdentityAccessPolicy.Object(allowed with { Entries = [.. allowed.Entries, new(Worker, 1, false, false)] }, Authority, true, true);
    }
    [Theory]
    [InlineData(0x10000000)]
    [InlineData(0x40000000)]
    [InlineData(0x80000)]
    [InlineData(0x40000)]
    [InlineData(0x10000)]
    [InlineData(0x40)]
    public void AncestorMustNotBeReplaceableByUntrustedAccount(int mask)
    {
        var facts = new IdentitySecurityFacts(IdentityAccessPolicy.InstallerSid, false, [new(Worker, mask, true, false)]);
        Assert.Throws<RelayIdentityStoreException>(() => IdentityAccessPolicy.Object(facts, Authority, false, false));
        IdentityAccessPolicy.Object(facts with { Entries = [new(Worker, 0x200a9, true, false)] }, Authority, false, false);
    }
    [Fact]
    public void CallbackAcesOnOsAncestorsAreEvaluatedConservativelyAndRejectedOnPrivateObjects()
    {
        if (!OperatingSystem.IsWindows()) return;
        VerifyCallbackAcesAndRealProgramDataWindows();
    }
    [SupportedOSPlatform("windows")]
    private static void VerifyCallbackAcesAndRealProgramDataWindows()
    {
        var readExec = BuildCallbackDescriptor(0x001200A9);
        var readExecFacts = WindowsIdentityAccess.ParseSecurityDescriptor(readExec, privateObject: false);
        IdentityAccessPolicy.Object(readExecFacts, Authority, privateObject: false, requireProtected: false);
        Assert.Equal("IDENTITY_ACL_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
            WindowsIdentityAccess.ParseSecurityDescriptor(readExec, privateObject: true)).Code);

        var writable = BuildCallbackDescriptor(0x00010000);
        var writableFacts = WindowsIdentityAccess.ParseSecurityDescriptor(writable, privateObject: false);
        Assert.Equal("IDENTITY_ACL_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
            IdentityAccessPolicy.Object(writableFacts, Authority, privateObject: false, requireProtected: false)).Code);

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        for (string? current = programData; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            var acl = new DirectoryInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var descriptor = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            var facts = WindowsIdentityAccess.ParseSecurityDescriptor(descriptor, privateObject: false);
            IdentityAccessPolicy.Object(facts, Authority, privateObject: false, requireProtected: false);
        }
    }
    [SupportedOSPlatform("windows")]
    private static RawSecurityDescriptor BuildCallbackDescriptor(int mask)
    {
        var owner = new SecurityIdentifier(IdentityAccessPolicy.InstallerSid);
        var system = new SecurityIdentifier(IdentityAccessPolicy.SystemSid);
        var trustee = new SecurityIdentifier("S-1-15-2-1");
        var dacl = new RawAcl(GenericAcl.AclRevision, 2);
        dacl.InsertAce(0, new CommonAce(AceFlags.ContainerInherit | AceFlags.ObjectInherit, AceQualifier.AccessAllowed, 0x1F01FF, system, false, null));
        dacl.InsertAce(1, new CommonAce(
            AceFlags.ContainerInherit | AceFlags.ObjectInherit,
            AceQualifier.AccessAllowed,
            mask,
            trustee,
            isCallback: true,
            opaque: [0x61, 0x72, 0x74, 0x78, 0, 0, 0, 0]));
        var raw = new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent, owner, system, null, dacl);
        var bytes = new byte[raw.BinaryLength]; raw.GetBinaryForm(bytes, 0);
        return new RawSecurityDescriptor(bytes, 0);
    }
    [Fact]
    public void RequireForInstallerValidatesAuthorityAclsWhenCurrentUserDiffersFromAuthoritySid()
    {
        if (!OperatingSystem.IsWindows()) return;
        VerifyRequireForInstallerWindows();
    }
    [SupportedOSPlatform("windows")]
    private static void VerifyRequireForInstallerWindows()
    {
        using var current = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate);
        const string distinctAuthoritySid = "S-1-5-21-999999991-888888882-777777773-4242";
        Assert.NotEqual(distinctAuthoritySid, current.User?.Value);

        var tempRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "jts-installer-acl-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var authorityDir = Directory.CreateDirectory(Path.Combine(tempRoot, "authority")).FullName;
            var configPath = Path.Combine(authorityDir, "authority.json");
            File.WriteAllText(configPath, "{}");
            File.WriteAllText(configPath + ".lease", "");
            File.WriteAllText(configPath + "-wal", "");
            File.WriteAllText(configPath + "-shm", "");

            // Strict runtime Require MUST continue rejecting any caller whose SID != expectedAccountSid!
            Assert.Equal("IDENTITY_ACCOUNT_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
                WindowsProtectedDataPath.Require(configPath, distinctAuthoritySid)).Code);

            // Real ProgramData security descriptor on this Windows host for ancestors above authorityDir.
            var programDataAcl = new DirectoryInfo(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
                .GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var osAncestorDescriptor = new RawSecurityDescriptor(programDataAcl.GetSecurityDescriptorBinaryForm(), 0);
            var validPrivateDescriptor = new RawSecurityDescriptor(
                $"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{distinctAuthoritySid})");

            RawSecurityDescriptor ReadValid(FileSystemInfo info)
                => info.FullName.StartsWith(authorityDir, StringComparison.OrdinalIgnoreCase)
                    ? validPrivateDescriptor
                    : osAncestorDescriptor;

            // 0. Public entrypoint exercises real WindowsPrincipal.IsInRole (TokenAccessLevels.Query | TokenAccessLevels.Duplicate)
            // without throwing SecurityException; when non-elevated, it throws IDENTITY_ACCOUNT_REJECTED.
            var isCurrentAdmin = !current.IsSystem && new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
            if (!isCurrentAdmin)
            {
                Assert.Equal("IDENTITY_ACCOUNT_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
                    WindowsProtectedDataPath.RequireForInstaller(configPath, distinctAuthoritySid)).Code);
            }
            else
            {
                Assert.Equal(
                    Path.GetFullPath(configPath),
                    WindowsProtectedDataPath.RequireForInstaller(configPath, distinctAuthoritySid, isElevatedNonSystemAdmin: null, ReadValid));
            }

            // 1. Non-admin caller is rejected even if ACLs are valid.
            Assert.Equal("IDENTITY_ACCOUNT_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
                WindowsProtectedDataPath.RequireForInstaller(configPath, distinctAuthoritySid, static _ => false, ReadValid)).Code);

            // 2. Non-canonical or builtin target authority SID is rejected even for an elevated administrator.
            foreach (var badSid in new[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-500" })
            {
                Assert.Equal("IDENTITY_ACCOUNT_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
                    WindowsProtectedDataPath.RequireForInstaller(configPath, badSid, static _ => true, ReadValid)).Code);
            }

            // 3. Elevated non-SYSTEM administrator caller succeeds when current.User != distinctAuthoritySid and all ACLs match!
            var verified = WindowsProtectedDataPath.RequireForInstaller(configPath, distinctAuthoritySid, static _ => true, ReadValid);
            Assert.Equal(Path.GetFullPath(configPath), verified);

            // 4. Tampered ACL on -wal sidecar (granting read to worker or Authenticated Users) is rejected!
            var tamperedWalDescriptor = new RawSecurityDescriptor(
                $"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{distinctAuthoritySid})(A;;FR;;;{Worker})");
            Assert.Equal("IDENTITY_ACL_REJECTED", Assert.Throws<RelayIdentityStoreException>(() =>
                WindowsProtectedDataPath.RequireForInstaller(
                    configPath,
                    distinctAuthoritySid,
                    static _ => true,
                    info => string.Equals(info.FullName, configPath + "-wal", StringComparison.OrdinalIgnoreCase)
                        ? tamperedWalDescriptor
                        : ReadValid(info))).Code);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }
    [NonWindowsIdentityFact]
    public void ProductionEntryPointsNeverFallBackToPortableProtection()
    {
        using var fixture = new IdentityFixture();
        Assert.Throws<PlatformNotSupportedException>(() => WindowsRelayIdentityStore.CreateNew(fixture.Path, fixture.EnrollmentId, Authority));
        Assert.Throws<PlatformNotSupportedException>(() => WindowsRelayIdentityStore.Open(fixture.Path, fixture.EnrollmentId, Authority, new string('a', 64)));
        Assert.Throws<PlatformNotSupportedException>(() => WindowsProtectedDataPath.RequireForInstaller(fixture.Path, Authority));
        Assert.False(File.Exists(fixture.Path));
    }
}

internal sealed class NonWindowsIdentityFactAttribute : FactAttribute
{
    public NonWindowsIdentityFactAttribute() { if (OperatingSystem.IsWindows()) Skip = "This case checks the non-Windows refusal only."; }
}
