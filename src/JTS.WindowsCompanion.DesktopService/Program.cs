using JTS.WindowsCompanion.DesktopService;

if (!OperatingSystem.IsWindowsVersionAtLeast(10) || !Environment.Is64BitProcess)
{
    Console.Error.WriteLine("DESKTOP_WINDOWS_X64_REQUIRED");
    return 10;
}

DesktopServiceLaunchOptions launchOptions;
try
{
    launchOptions = DesktopServiceArguments.Parse(args);
}
catch (ArgumentException)
{
    Console.Error.WriteLine("DESKTOP_CLI_ARGUMENTS_REJECTED");
    return 11;
}

try
{
    using var shutdown = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        shutdown.Cancel();
    };

    return launchOptions.Mode switch
    {
        DesktopServiceMode.Service => WindowsDesktopServiceHost.Run(),
        DesktopServiceMode.SessionHost => await SessionHostRunner.RunAsync(launchOptions, shutdown.Token).ConfigureAwait(false),
        DesktopServiceMode.UserAgent => await UserAgentRunner.RunAsync(launchOptions, shutdown.Token).ConfigureAwait(false),
        DesktopServiceMode.PairingPrompt => await PairingPromptRunner.RunAsync(launchOptions, shutdown.Token).ConfigureAwait(false),
        DesktopServiceMode.ApplyUpdate => await SelfUpdateRunner.RunAsync(launchOptions, shutdown.Token).ConfigureAwait(false),
        _ => 11,
    };
}
catch (OperationCanceledException)
{
    return 0;
}
catch (UnauthorizedAccessException)
{
    Console.Error.WriteLine("DESKTOP_IDENTITY_OR_ACCESS_REJECTED");
    return 72;
}
catch
{
    // Never emit IPC payloads, paths, or credential content to stderr.
    Console.Error.WriteLine("DESKTOP_SERVICE_FAILED");
    return 70;
}
