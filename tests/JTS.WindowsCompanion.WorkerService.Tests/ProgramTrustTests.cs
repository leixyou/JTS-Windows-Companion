using System.Runtime.Versioning;
using Xunit;

namespace JTS.WindowsCompanion.WorkerService.Tests;

public sealed class ProgramTrustTests
{
    [Theory]
    [InlineData(CompanionServiceProgram.Worker, "JTS.WindowsCompanion.WorkerRunner.exe")]
    [InlineData(CompanionServiceProgram.Authority, "JTS.WindowsCompanion.AuthorityService.exe")]
    [InlineData(CompanionServiceProgram.AuthorityProvisioner, "JTS.WindowsCompanion.AuthorityProvisioner.exe")]
    [InlineData(CompanionServiceProgram.Desktop, "JTS.WindowsCompanion.DesktopService.exe")]
    public void ExecutableFileNameMapsExactServiceProgramBinary(CompanionServiceProgram program, string expectedFileName)
    {
        Assert.Equal(expectedFileName, WindowsServiceProgramTrust.ExecutableFileName(program));
    }

    [Fact]
    public void UnknownCompanionServiceProgramIsRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            WindowsServiceProgramTrust.ExecutableFileName((CompanionServiceProgram)999));

        if (OperatingSystem.IsWindows())
        {
            VerifyUnknownProgramOpenOnWindows();
        }
    }

    [Fact]
    public void DesktopProgramTrustRejectsMismatchedExecutableNamesAndAcceptsExactDesktopServiceNameBeforeManifestCheck()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        VerifyDesktopProgramOpenOnWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyUnknownProgramOpenOnWindows()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            WindowsServiceProgramTrust.Open(@"C:\Program Files\JTS Companion\JTS.WindowsCompanion.DesktopService.exe", (CompanionServiceProgram)999));
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyDesktopProgramOpenOnWindows()
    {
        var wrongRole = Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsServiceProgramTrust.Open(@"C:\Program Files\JTS Companion\JTS.WindowsCompanion.WorkerRunner.exe", CompanionServiceProgram.Desktop));
        Assert.Equal("SERVICE_PROGRAM_NAME_REJECTED", wrongRole.Message);

        var arbitraryExe = Assert.Throws<UnauthorizedAccessException>(() =>
            WindowsServiceProgramTrust.Open(@"C:\Windows\System32\cmd.exe", CompanionServiceProgram.Desktop));
        Assert.Equal("SERVICE_PROGRAM_NAME_REJECTED", arbitraryExe.Message);

        // Matching basename (case-insensitive) passes the program-name check and fails closed on missing release manifest.
        var tempDir = Path.Combine(Path.GetTempPath(), $"jts-prog-trust-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var candidate = Path.Combine(tempDir, "JTS.WindowsCompanion.DesktopService.exe");
            File.WriteAllBytes(candidate, [0x4D, 0x5A]);

            var ex = Record.Exception(() => WindowsServiceProgramTrust.Open(candidate, CompanionServiceProgram.Desktop));
            Assert.NotNull(ex);
            Assert.NotEqual("SERVICE_PROGRAM_NAME_REJECTED", ex.Message);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
