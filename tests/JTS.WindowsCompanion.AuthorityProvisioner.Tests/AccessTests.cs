using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace JTS.WindowsCompanion.AuthorityProvisioner.Tests;

public sealed class AccessTests
{
    private static ProvisioningSecurity Valid => new(ProvisioningIntentAccess.AdminSid, true,
        [new(ProvisioningIntentAccess.AdminSid, 0x1f01ff, true), new(ProvisioningFixture.Authority, 0x120089, true)]);
    [Fact]
    public void AdministratorOwnedReadOnlyIntentIsAccepted() => ProvisioningIntentAccess.Require(Valid, true);
    [Theory]
    [InlineData(0x10000000)] [InlineData(0x40000000)] [InlineData(0x40000)] [InlineData(0x80000)]
    [InlineData(0x10000)] [InlineData(0x40)] [InlineData(2)] [InlineData(4)] [InlineData(0x10)] [InlineData(0x100)]
    public void AccountCannotForgeIntentByChangingContentOrReplacingParents(int right)
    {
        var facts = Valid with { Entries = [.. Valid.Entries, new(ProvisioningFixture.Authority, right, true)] };
        Assert.Throws<ProvisioningException>(() => ProvisioningIntentAccess.Require(facts, true));
        Assert.Throws<ProvisioningException>(() => ProvisioningIntentAccess.Require(facts with
            { Entries = [new(ProvisioningFixture.Worker, right, true, InheritOnly: true)] }, true));
    }
    [Fact]
    public void AccountOwnedOrInheritedIntentIsNotInstallerApproval()
    {
        Assert.Throws<ProvisioningException>(() => ProvisioningIntentAccess.Require(Valid with { Owner = ProvisioningFixture.Authority }, true));
        Assert.Throws<ProvisioningException>(() => ProvisioningIntentAccess.Require(Valid with { Protected = false }, true));
    }
    [Fact]
    public void AncestorsCanPermitSiblingCreationButNotReplacement()
    {
        ProvisioningIntentAccess.Require(Valid with { Protected = false, Entries = [new("S-1-5-11", 4, true)] }, false);
        Assert.Throws<ProvisioningException>(() => ProvisioningIntentAccess.Require(Valid with { Entries = [new("S-1-5-11", 0x40, true)] }, false));
    }
    [Fact]
    public void CallbackAcesOnOsAncestorsAreEvaluatedConservativelyAndRejectedOnGuardedObjects()
    {
        if (!OperatingSystem.IsWindows()) return;
        VerifyCallbackAcesAndRealProgramDataWindows();
    }
    [SupportedOSPlatform("windows")]
    private static void VerifyCallbackAcesAndRealProgramDataWindows()
    {
        var readExec = BuildCallbackDescriptor(0x001200A9);
        ProvisioningIntentAccess.Require(WindowsAuthorityProvisioning.ParseIntentSecurityDescriptor(readExec, guarded: false), protectedObject: false);
        Assert.Equal("PROVISION_INTENT_ACL_REJECTED", Assert.Throws<ProvisioningException>(() =>
            WindowsAuthorityProvisioning.ParseIntentSecurityDescriptor(readExec, guarded: true)).Code);

        var writable = BuildCallbackDescriptor(0x00010000);
        var writableFacts = WindowsAuthorityProvisioning.ParseIntentSecurityDescriptor(writable, guarded: false);
        Assert.Equal("PROVISION_INTENT_ACL_REJECTED", Assert.Throws<ProvisioningException>(() =>
            ProvisioningIntentAccess.Require(writableFacts, protectedObject: false)).Code);

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        for (string? current = programData; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            var acl = new DirectoryInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var descriptor = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            var facts = WindowsAuthorityProvisioning.ParseIntentSecurityDescriptor(descriptor, guarded: false);
            ProvisioningIntentAccess.Require(facts, protectedObject: false);
        }
    }
    [SupportedOSPlatform("windows")]
    private static RawSecurityDescriptor BuildCallbackDescriptor(int mask)
    {
        var owner = new SecurityIdentifier(ProvisioningIntentAccess.AdminSid);
        var system = new SecurityIdentifier(ProvisioningIntentAccess.SystemSid);
        var trustee = new SecurityIdentifier("S-1-15-2-1");
        var dacl = new RawAcl(GenericAcl.AclRevision, 2);
        dacl.InsertAce(0, new CommonAce(AceFlags.ContainerInherit | AceFlags.ObjectInherit, AceQualifier.AccessAllowed, 0x1F01FF, owner, false, null));
        dacl.InsertAce(1, new CommonAce(
            AceFlags.ContainerInherit | AceFlags.ObjectInherit,
            AceQualifier.AccessAllowed,
            mask,
            trustee,
            isCallback: true,
            opaque: [0x61, 0x72, 0x74, 0x78, 0, 0, 0, 0]));
        var raw = new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected, owner, system, null, dacl);
        var bytes = new byte[raw.BinaryLength]; raw.GetBinaryForm(bytes, 0);
        return new RawSecurityDescriptor(bytes, 0);
    }
}
