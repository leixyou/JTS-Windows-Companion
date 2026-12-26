using System.Runtime.InteropServices;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class Program
{
    [STAThread]
    private static int Main(string[] arguments)
    {
        SetupEntryPlan plan;
        try
        {
            plan = SetupEntryArguments.ParsePlan(arguments);
        }
        catch (LanRelayException lanError)
        {
            Console.Error.WriteLine(LanDirectInput.SafeErrorCode(lanError.Code));
            return 2;
        }
        catch (ArgumentException)
        {
            Console.Error.WriteLine("SETUP_ARGUMENTS_REJECTED");
            return 2;
        }

        var mode = plan.Mode;
        var cli = mode is SetupEntryMode.Status or SetupEntryMode.EnrollStandardInput or SetupEntryMode.LanDirectInstallation
            || plan.IsLanDirect;
        if (!Environment.UserInteractive || RuntimeInformation.ProcessArchitecture != Architecture.X64) return 3;
        try
        {
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
            ApplicationConfiguration.Initialize();
            using var bundle = SetupBundle.OpenCurrent();
            if (mode == SetupEntryMode.DelegatedInstallation) return DelegatedSetup.Run(plan, bundle.Directory);
            if (mode == SetupEntryMode.LanDirectInstallation) return EnrollmentCommand.RunLanDirectInstallAsync(plan, bundle.Directory).GetAwaiter().GetResult();
            if (cli) return EnrollmentCommand.RunAsync(plan, bundle.Directory).GetAwaiter().GetResult();
            using var form = new SetupForm(bundle.Directory, WindowsInstallationPresence.Inspect());
            Application.Run(form);
            return form.ExitCode;
        }
        catch (Exception error)
        {
            if (cli)
            {
                Console.Error.WriteLine(error switch
                {
                    LanRelayException lan => LanDirectInput.SafeErrorCode(lan.Code),
                    EnrollmentException enrollment => EnrollmentCommand.SafeErrorCode(enrollment.Code),
                    _ => "SETUP_OPERATION_FAILED",
                });
            }
            else
            {
                // Never expose exception messages, paths, environment data or nested errors to this elevated UI.
                MessageBox.Show("The connection manager could not be opened safely. Keep the complete, unmodified release bundle together and check the local service. No automatic repair was attempted.",
                    SetupText.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            return 1;
        }
    }
}
