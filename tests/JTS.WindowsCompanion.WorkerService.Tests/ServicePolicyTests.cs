using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Xunit;

namespace JTS.WindowsCompanion.WorkerService.Tests;

public sealed class ServicePolicyTests
{
    internal const string Authority = "S-1-5-80-1-2-3-4-5", Worker = "S-1-5-21-1-2-3-1001";
    internal static WorkerServiceInstallation Installation() => new(@"C:\Program Files\JTS Companion\JTS.WindowsCompanion.WorkerRunner.exe", @".\JTSWorker25", Worker);
    private static ServiceFacts Good()
    {
        var install = Installation();
        return new ServiceFacts(0x10, 3, '"' + install.ExecutablePath + "\" --service", install.AccountName, install.AccountSid,
            ["SeChangeNotifyPrivilege"], 1, false, false, 0, false,
            new SecurityFacts(WorkerServicePolicy.SystemSid, true,
                [new(WorkerServicePolicy.SystemSid, 0xF01FF, true), new(WorkerServicePolicy.AdminSid, 0xF01FF, true), new(Authority, WorkerServicePolicy.AuthorityServiceRights, true)]));
    }
    [Fact]
    public void ExactOnDemandStandardAccountServiceIsAccepted() => WorkerServicePolicy.Validate(Installation(), Authority, Good());
    [Theory]
    [InlineData("auto")]
    [InlineData("shared")]
    [InlineData("interactive")]
    [InlineData("system")]
    [InlineData("arguments")]
    [InlineData("argument-case")]
    [InlineData("unquoted")]
    [InlineData("recovery")]
    [InlineData("failure-flag")]
    [InlineData("trigger")]
    [InlineData("delay")]
    [InlineData("privileges")]
    [InlineData("default-privileges")]
    [InlineData("service-sid")]
    public void ConfigurationExpansionOrAutomaticRestartIsRejected(string mutation)
    {
        var good = Good();
        var changed = mutation switch
        {
            "auto" => good with { StartType = 2 }, "shared" => good with { Type = 0x20 }, "interactive" => good with { Type = 0x110 },
            "system" => good with { AccountName = "LocalSystem", AccountSid = "S-1-5-18" },
            "arguments" => good with { Command = good.Command + " extra" }, "unquoted" => good with { Command = good.Command.Replace("\"", "") },
            "argument-case" => good with { Command = good.Command.Replace("--service", "--SERVICE", StringComparison.Ordinal) },
            "recovery" => good with { RecoveryActions = true }, "failure-flag" => good with { FailureFlag = true },
            "trigger" => good with { Triggers = 1 }, "delay" => good with { DelayedStart = true },
            "privileges" => good with { RequiredPrivileges = ["SeChangeNotifyPrivilege", "SeImpersonatePrivilege"] },
            "default-privileges" => good with { RequiredPrivileges = [] }, "service-sid" => good with { ServiceSidType = 0 },
            _ => throw new InvalidOperationException(),
        };
        Assert.Throws<WorkerServiceException>(() => WorkerServicePolicy.Validate(Installation(), Authority, changed));
    }
    [Theory]
    [InlineData("write-config")]
    [InlineData("worker-start")]
    [InlineData("everyone")]
    [InlineData("owner")]
    [InlineData("inherit")]
    [InlineData("missing")]
    public void WorkerOrOtherAccountsCannotControlOrReconfigureService(string mutation)
    {
        var good = Good(); var security = good.Security;
        security = mutation switch
        {
            "write-config" => security with { Entries = [new(Authority, WorkerServicePolicy.AuthorityServiceRights | 2, true)] },
            "worker-start" => security with { Entries = [.. security.Entries, new(Worker, 0x10, true)] },
            "everyone" => security with { Entries = [.. security.Entries, new("S-1-1-0", 0x10, true)] },
            "owner" => security with { Owner = Worker }, "inherit" => security with { Protected = false },
            "missing" => security with { Entries = [] }, _ => throw new InvalidOperationException(),
        };
        Assert.Throws<WorkerServiceException>(() => WorkerServicePolicy.Validate(Installation(), Authority, good with { Security = security }));
    }
    [Fact]
    public void ParentSiblingCreationIsNotConfusedWithReplacementOfProtectedProgram()
    {
        var security = new SecurityFacts(WorkerServicePolicy.SystemSid, false, [new("S-1-5-11", 4, true)]);
        WorkerServicePolicy.ValidateProgramObject(security, canCreateContent: false);
        Assert.Throws<WorkerServiceException>(() => WorkerServicePolicy.ValidateProgramObject(security, canCreateContent: true));
        foreach (var right in new[] { 2, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000 })
            Assert.Throws<WorkerServiceException>(() => WorkerServicePolicy.ValidateProgramObject(security with { Entries = [new(Worker, right, true)] }, true));
        Assert.Throws<WorkerServiceException>(() => WorkerServicePolicy.ValidateProgramObject(security with { Owner = Worker }, false));
    }
    [Fact]
    public void RejectsRemoteAccountAdminAccountAndUnexpectedWorkerBinary()
    {
        var executable = Installation().ExecutablePath;
        Assert.Throws<ArgumentException>(() => new WorkerServiceInstallation(executable, @"DOMAIN\worker", Worker));
        Assert.Throws<ArgumentException>(() => new WorkerServiceInstallation(executable, @".\worker", "S-1-5-21-1-2-3-500"));
        Assert.Throws<ArgumentException>(() => new WorkerServiceInstallation(@"C:\cmd.exe", @".\worker", Worker));
        Assert.Throws<ArgumentException>(() => new WorkerServiceInstallation(@"\\server\JTS.WindowsCompanion.WorkerRunner.exe", @".\worker", Worker));
    }
    [Fact]
    public void NativeStringsMustStayWithinTheirReturnedBuffer()
    {
        var bytes = Encoding.Unicode.GetBytes("a\0b\0\0"); using var buffer = new ScmBuffer(bytes.Length);
        Marshal.Copy(bytes, 0, buffer.Pointer, bytes.Length);
        Assert.Equal(new[] { "a", "b" }, buffer.MultiString(buffer.Pointer));
        Assert.Throws<WorkerServiceException>(() => buffer.String(buffer.Pointer + bytes.Length));
        Assert.Throws<WorkerServiceException>(() => buffer.String(buffer.Pointer - 2));
        Marshal.Copy(Encoding.Unicode.GetBytes("abcde"), 0, buffer.Pointer, bytes.Length);
        Assert.Throws<WorkerServiceException>(() => buffer.String(buffer.Pointer));
    }
    [Fact]
    public void CallbackAcesOnOsAncestorsAreEvaluatedConservativelyAndRejectedOnLeafAndServiceObjects()
    {
        if (!OperatingSystem.IsWindows()) return;
        VerifyCallbackAcesAndRealProgramFilesWindows();
    }
    [SupportedOSPlatform("windows")]
    private static void VerifyCallbackAcesAndRealProgramFilesWindows()
    {
        var readExecBytes = BuildCallbackDescriptorBytes(0x001200A9);
        var ancestorFacts = WindowsServiceInspection.ParseSecurityBytes(readExecBytes, allowCallbackAces: true);
        WorkerServicePolicy.ValidateProgramObject(ancestorFacts, canCreateContent: false);

        // Leaf program directories/binaries and service security descriptors must continue rejecting callback ACEs!
        Assert.Equal("WORKER_ACL_INVALID", Assert.Throws<WorkerServiceException>(() =>
            WindowsServiceInspection.ParseSecurityBytes(readExecBytes, allowCallbackAces: false)).Code);

        // Conditional untrusted write/delete/change-DACL on an OS ancestor must still be rejected!
        var writableBytes = BuildCallbackDescriptorBytes(0x00010000);
        var writableFacts = WindowsServiceInspection.ParseSecurityBytes(writableBytes, allowCallbackAces: true);
        Assert.Equal("WORKER_PROGRAM_WRITABLE", Assert.Throws<WorkerServiceException>(() =>
            WorkerServicePolicy.ValidateProgramObject(writableFacts, canCreateContent: false)).Code);

        // Real Windows 10/11 C:\Program Files and C:\ descriptors must pass ancestor verification!
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        for (string? current = programFiles; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            var acl = new DirectoryInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var facts = WindowsServiceInspection.ParseSecurityBytes(acl.GetSecurityDescriptorBinaryForm(), allowCallbackAces: true);
            WorkerServicePolicy.ValidateProgramObject(facts, canCreateContent: false);
        }

        // If a real single-file Companion binary exists under C:\Program Files\JTS Terminal\Companion25 (e.g. retained .failed stage), verify end-to-end VerifyProgramAcl too.
        var companionProgramRoot = Path.Combine(programFiles, "JTS Terminal", "Companion25");
        if (Directory.Exists(companionProgramRoot))
        {
            var candidate = Directory.EnumerateFiles(companionProgramRoot, "JTS.WindowsCompanion.WorkerRunner.exe", SearchOption.AllDirectories)
                .FirstOrDefault(static p =>
                    !File.Exists(Path.ChangeExtension(p, ".dll"))
                    && !File.Exists(Path.ChangeExtension(p, ".runtimeconfig.json")));
            if (candidate is not null)
                WindowsServiceInspection.VerifyProgramAcl(candidate);
        }
    }
    [SupportedOSPlatform("windows")]
    private static byte[] BuildCallbackDescriptorBytes(int mask)
    {
        var owner = new SecurityIdentifier(WorkerServicePolicy.InstallerSid);
        var system = new SecurityIdentifier(WorkerServicePolicy.SystemSid);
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
        return bytes;
    }
}
