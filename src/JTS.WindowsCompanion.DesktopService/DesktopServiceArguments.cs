using System.Globalization;

namespace JTS.WindowsCompanion.DesktopService;

public enum DesktopServiceMode
{
    Service = 0,
    SessionHost = 1,
    UserAgent = 2,
    PairingPrompt = 3,
    ApplyUpdate = 4,
}

public sealed record DesktopServiceLaunchOptions(
    DesktopServiceMode Mode,
    string? PipeName = null,
    int? SessionId = null,
    string? SharedRootPath = null,
    string? UpdateStagingDirectory = null,
    string? UpdateManifestPath = null,
    string? UpdateProgramDirectory = null);

public static class DesktopServiceArguments
{
    public const string ServiceName = "JTSCompanionDesktop25";
    public const string DefaultBrokerPipeName = "JTSCompanionDesktopBroker25";
    public const int MaximumPipeNameLength = 128;
    public const int MaximumSharedRootLength = 1024;

    public static DesktopServiceLaunchOptions Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length == 0)
        {
            throw Invalid("DESKTOP_CLI_ARGUMENTS_REQUIRED");
        }

        return args[0] switch
        {
            "--service" => ParseServiceMode(args),
            "--session-host" => ParseSessionHostMode(args),
            "--user-agent" => ParseUserAgentMode(args),
            "--pairing-prompt" => ParsePairingPromptMode(args),
            "--apply-update" => ParseApplyUpdateMode(args),
            _ => throw Invalid("DESKTOP_CLI_MODE_INVALID"),
        };
    }

    public static bool IsSafeLocalPipeName(string? pipeName)
    {
        if (string.IsNullOrEmpty(pipeName) || pipeName.Length > MaximumPipeNameLength)
        {
            return false;
        }

        if (pipeName is "." or "..")
        {
            return false;
        }

        foreach (var ch in pipeName)
        {
            var valid = (ch is >= 'A' and <= 'Z')
                || (ch is >= 'a' and <= 'z')
                || (ch is >= '0' and <= '9')
                || ch is '-' or '_' or '.';
            if (!valid)
            {
                return false;
            }
        }

        return true;
    }

    private static DesktopServiceLaunchOptions ParseServiceMode(string[] args)
    {
        if (args.Length != 1)
        {
            throw Invalid("DESKTOP_CLI_SERVICE_NO_EXTRA_ARGUMENTS");
        }

        return new DesktopServiceLaunchOptions(DesktopServiceMode.Service);
    }

    private static DesktopServiceLaunchOptions ParseSessionHostMode(string[] args)
    {
        if (args.Length != 5
            || !string.Equals(args[1], "--pipe", StringComparison.Ordinal)
            || !string.Equals(args[3], "--session", StringComparison.Ordinal))
        {
            throw Invalid("DESKTOP_CLI_SESSION_HOST_ARGUMENTS_INVALID");
        }

        var pipeName = RequireSafePipeName(args[2]);
        var sessionId = RequireInteractiveSessionId(args[4]);
        return new DesktopServiceLaunchOptions(
            DesktopServiceMode.SessionHost,
            PipeName: pipeName,
            SessionId: sessionId);
    }

    private static DesktopServiceLaunchOptions ParseUserAgentMode(string[] args)
    {
        if (args.Length != 7
            || !string.Equals(args[1], "--pipe", StringComparison.Ordinal)
            || !string.Equals(args[3], "--session", StringComparison.Ordinal)
            || !string.Equals(args[5], "--shared-root", StringComparison.Ordinal))
        {
            throw Invalid("DESKTOP_CLI_USER_AGENT_ARGUMENTS_INVALID");
        }

        var pipeName = RequireSafePipeName(args[2]);
        var sessionId = RequireInteractiveSessionId(args[4]);
        var sharedRoot = RequireSafeSharedRoot(args[6]);
        return new DesktopServiceLaunchOptions(
            DesktopServiceMode.UserAgent,
            PipeName: pipeName,
            SessionId: sessionId,
            SharedRootPath: sharedRoot);
    }

    private static DesktopServiceLaunchOptions ParsePairingPromptMode(string[] args)
    {
        if (args.Length == 1)
        {
            return new DesktopServiceLaunchOptions(DesktopServiceMode.PairingPrompt);
        }

        if (args.Length == 3 && string.Equals(args[1], "--session", StringComparison.Ordinal))
        {
            var sessionId = RequireInteractiveSessionId(args[2]);
            return new DesktopServiceLaunchOptions(
                DesktopServiceMode.PairingPrompt,
                SessionId: sessionId);
        }

        throw Invalid("DESKTOP_CLI_PAIRING_PROMPT_ARGUMENTS_INVALID");
    }

    private static DesktopServiceLaunchOptions ParseApplyUpdateMode(string[] args)
    {
        if (args.Length != 7
            || !string.Equals(args[1], "--staging", StringComparison.Ordinal)
            || !string.Equals(args[3], "--manifest", StringComparison.Ordinal)
            || !string.Equals(args[5], "--program-dir", StringComparison.Ordinal))
        {
            throw Invalid("DESKTOP_CLI_APPLY_UPDATE_ARGUMENTS_INVALID");
        }

        var staging = RequireSafeSharedRoot(args[2]);
        var manifest = RequireSafeSharedRoot(args[4]);
        var programDir = RequireSafeSharedRoot(args[6]);
        return new DesktopServiceLaunchOptions(
            DesktopServiceMode.ApplyUpdate,
            UpdateStagingDirectory: staging,
            UpdateManifestPath: manifest,
            UpdateProgramDirectory: programDir);
    }

    private static string RequireSafePipeName(string? value)
    {
        if (!IsSafeLocalPipeName(value))
        {
            throw Invalid("DESKTOP_CLI_PIPE_NAME_INVALID");
        }

        return value!;
    }

    private static int RequireInteractiveSessionId(string? value)
    {
        if (string.IsNullOrEmpty(value)
            || !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var sessionId)
            || sessionId < 1
            || !string.Equals(sessionId.ToString(CultureInfo.InvariantCulture), value, StringComparison.Ordinal))
        {
            throw Invalid("DESKTOP_CLI_SESSION_ID_INVALID");
        }

        return sessionId;
    }

    private static string RequireSafeSharedRoot(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaximumSharedRootLength)
        {
            throw Invalid("DESKTOP_CLI_SHARED_ROOT_INVALID");
        }

        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                throw Invalid("DESKTOP_CLI_SHARED_ROOT_INVALID");
            }
        }

        if (value.StartsWith(@"\\", StringComparison.Ordinal)
            || value.StartsWith("//", StringComparison.Ordinal)
            || !Path.IsPathFullyQualified(value))
        {
            throw Invalid("DESKTOP_CLI_SHARED_ROOT_INVALID");
        }

        var fullPath = Path.GetFullPath(value);
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw Invalid("DESKTOP_CLI_SHARED_ROOT_INVALID");
        }

        return fullPath;
    }

    private static ArgumentException Invalid(string code) => new(code);
}
