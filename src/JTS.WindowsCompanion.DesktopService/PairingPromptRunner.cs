using System.Buffers;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;

namespace JTS.WindowsCompanion.DesktopService;

public static class PairingPromptRunner
{
    public const int MaximumStdinJsonBytes = 4096;

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    private static readonly HashSet<string> AllowedPromptKeys = new(StringComparer.Ordinal)
    {
        "version",
        "invitationId",
        "controllerName",
        "controllerDeviceId",
        "sasCode",
        "expiresAtUnixSeconds",
    };

    public static byte[] SerializePromptInput(DesktopBrokerPromptDirectPairingRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.InvitationId == Guid.Empty
            || string.IsNullOrWhiteSpace(request.ControllerName)
            || !string.Equals(request.ControllerName.Trim(), request.ControllerName, StringComparison.Ordinal)
            || request.ControllerName.Any(char.IsControl)
            || StrictUtf8.GetByteCount(request.ControllerName) > 128
            || !DesktopBrokerWire.IsLowercaseHex64(request.ControllerDeviceId)
            || !DesktopBrokerWire.IsValidSasCode(request.SasCode)
            || request.ExpiresAtUnixSeconds <= 0)
        {
            throw new ArgumentException("Invalid direct pairing prompt input.", nameof(request));
        }

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", 1);
            writer.WriteString("invitationId", request.InvitationId.ToString("D"));
            writer.WriteString("controllerName", request.ControllerName);
            writer.WriteString("controllerDeviceId", request.ControllerDeviceId);
            writer.WriteString("sasCode", request.SasCode);
            writer.WriteNumber("expiresAtUnixSeconds", request.ExpiresAtUnixSeconds);
            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static DesktopBrokerPromptDirectPairingRequest ParsePromptInput(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.Length is < 1 or > MaximumStdinJsonBytes)
            throw new ArgumentException("PAIRING_PROMPT_STDIN_LIMIT");

        if (utf8Json.Length >= 3 && utf8Json[0] == 0xEF && utf8Json[1] == 0xBB && utf8Json[2] == 0xBF)
            throw new ArgumentException("PAIRING_PROMPT_STDIN_BOM_REJECTED");

        string jsonString;
        try
        {
            jsonString = StrictUtf8.GetString(utf8Json);
        }
        catch (DecoderFallbackException ex)
        {
            throw new ArgumentException("PAIRING_PROMPT_STDIN_UTF8_INVALID", ex);
        }

        using var doc = JsonDocument.Parse(
            jsonString,
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });

        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("PAIRING_PROMPT_STDIN_JSON_INVALID");

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in root.EnumerateObject())
        {
            if (!AllowedPromptKeys.Contains(prop.Name) || !seen.Add(prop.Name))
                throw new ArgumentException("PAIRING_PROMPT_STDIN_PROPERTY_INVALID");
        }

        if (seen.Count != AllowedPromptKeys.Count)
            throw new ArgumentException("PAIRING_PROMPT_STDIN_MISSING_PROPERTY");

        var versionProp = root.GetProperty("version");
        if (versionProp.ValueKind != JsonValueKind.Number || !versionProp.TryGetInt32(out var version) || version != 1)
            throw new ArgumentException("PAIRING_PROMPT_STDIN_VERSION_INVALID");

        var invText = root.GetProperty("invitationId").GetString();
        if (string.IsNullOrEmpty(invText)
            || !Guid.TryParseExact(invText, "D", out var invitationId)
            || invitationId == Guid.Empty
            || !string.Equals(invitationId.ToString("D"), invText, StringComparison.Ordinal))
        {
            throw new ArgumentException("PAIRING_PROMPT_STDIN_INVITATION_INVALID");
        }

        var controllerName = root.GetProperty("controllerName").GetString();
        if (string.IsNullOrWhiteSpace(controllerName)
            || !string.Equals(controllerName.Trim(), controllerName, StringComparison.Ordinal)
            || controllerName.Any(char.IsControl)
            || StrictUtf8.GetByteCount(controllerName) > 128)
        {
            throw new ArgumentException("PAIRING_PROMPT_STDIN_NAME_INVALID");
        }

        var controllerDeviceId = root.GetProperty("controllerDeviceId").GetString();
        if (!DesktopBrokerWire.IsLowercaseHex64(controllerDeviceId))
            throw new ArgumentException("PAIRING_PROMPT_STDIN_DEVICE_INVALID");

        var sasCode = root.GetProperty("sasCode").GetString();
        if (!DesktopBrokerWire.IsValidSasCode(sasCode))
            throw new ArgumentException("PAIRING_PROMPT_STDIN_SAS_INVALID");

        var expiresProp = root.GetProperty("expiresAtUnixSeconds");
        if (expiresProp.ValueKind != JsonValueKind.Number
            || !expiresProp.TryGetInt64(out var expiresAtUnixSeconds)
            || expiresAtUnixSeconds <= 0)
        {
            throw new ArgumentException("PAIRING_PROMPT_STDIN_EXPIRY_INVALID");
        }

        return new DesktopBrokerPromptDirectPairingRequest(
            invitationId,
            controllerName,
            controllerDeviceId!,
            sasCode!,
            expiresAtUnixSeconds);
    }

    public static async Task<int> RunAsync(DesktopServiceLaunchOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Mode != DesktopServiceMode.PairingPrompt)
            throw new ArgumentException("Invalid --pairing-prompt launch options.", nameof(options));

        // CRITICAL SECURITY INVARIANT: Reject LocalSystem (S-1-5-18), LocalService, NetworkService,
        // Session 0, or mismatched session BEFORE reading stdin or initializing any UI!
        var expectedSessionId = options.SessionId ?? Win32TokenHelpers.GetCurrentProcessSessionId();
        _ = UserAgentRunner.VerifyProcessIdentityOrThrow(expectedSessionId);

        byte[] stdinBytes;
        await using (var stdin = Console.OpenStandardInput())
        {
            var buffer = new byte[MaximumStdinJsonBytes + 1];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = await stdin.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    break;
                total += read;
            }

            if (total is < 1 or > MaximumStdinJsonBytes)
                throw new ArgumentException("PAIRING_PROMPT_STDIN_LIMIT");

            stdinBytes = buffer.AsSpan(0, total).ToArray();
        }

        var promptRequest = ParsePromptInput(stdinBytes);
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        string decision;
        if (promptRequest.ExpiresAtUnixSeconds <= nowUnix)
        {
            decision = DesktopBrokerWire.DecisionExpired;
        }
        else
        {
            decision = ShowWindowOnStaThread(promptRequest, cancellationToken);
        }

        var replyBytes = DesktopBrokerWire.EncodePromptDecisionResponse(decision);
        await using var stdout = Console.OpenStandardOutput();
        await stdout.WriteAsync(replyBytes, cancellationToken).ConfigureAwait(false);
        await stdout.FlushAsync(cancellationToken).ConfigureAwait(false);
        return 0;
    }

    private static string ShowWindowOnStaThread(
        DesktopBrokerPromptDirectPairingRequest request,
        CancellationToken cancellationToken)
    {
        string decision = DesktopBrokerWire.DecisionUnavailable;
        Exception? failure = null;

        var staThread = new Thread(() =>
        {
            try
            {
                // Re-verify live interactive non-SYSTEM identity on the UI STA thread too!
                _ = UserAgentRunner.VerifyProcessIdentityOrThrow(Win32TokenHelpers.GetCurrentProcessSessionId());

                SynchronizationContext.SetSynchronizationContext(
                    new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));

                var window = new DirectPairingApprovalWindow(request);
                using var cancelReg = cancellationToken.Register(() =>
                {
                    window.Dispatcher.BeginInvoke(() => window.CloseForCancellation());
                });

                if (Application.Current is not null)
                {
                    _ = window.ShowDialog();
                }
                else
                {
                    var app = new Application
                    {
                        ShutdownMode = ShutdownMode.OnMainWindowClose,
                    };
                    _ = app.Run(window);
                }

                decision = window.Decision;
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });

        staThread.SetApartmentState(ApartmentState.STA);
        staThread.IsBackground = true;
        staThread.Start();
        staThread.Join();

        if (failure is not null)
            ExceptionDispatchInfo.Capture(failure).Throw();

        return decision;
    }
}
