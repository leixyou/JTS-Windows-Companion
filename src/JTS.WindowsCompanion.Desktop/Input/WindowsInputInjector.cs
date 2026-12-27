using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.Desktop.Input;

public interface IInputSynthesisBackend
{
    DesktopMonitorBounds GetVirtualScreenBounds();

    void BindToInputDesktop();

    void SendMouseMoveNormalized(int normalizedX, int normalizedY);

    void SendMouseButton(DesktopMouseButton button, bool pressed);

    void SendMouseWheel(int delta);

    void SendVirtualKey(ushort virtualKey, bool pressed);

    void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units);

    void SendSecureAttentionSequence();
}

/// <summary>
/// Validates and dispatches desktop-v1 input actions and credential fills against the single-use
/// ObservationLedger, tracks held buttons/keys in HeldInputJournal, normalizes virtual-desktop pointer
/// coordinates, and zeroes all credential buffers via CryptographicOperations.ZeroMemory.
/// </summary>
public sealed class WindowsInputInjector
{
    public const int MaximumTextCodeUnits = 4096;
    public const int MaximumCredentialUtf8Bytes = 1024;
    public const int MaximumChordKeys = 8;

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    private readonly ObservationLedger _observations;
    private readonly HeldInputJournal _heldInputs;
    private readonly IInputSynthesisBackend _backend;

    public WindowsInputInjector(
        ObservationLedger observations,
        HeldInputJournal heldInputs,
        IInputSynthesisBackend? backend = null)
    {
        _observations = observations ?? throw new ArgumentNullException(nameof(observations));
        _heldInputs = heldInputs ?? throw new ArgumentNullException(nameof(heldInputs));
        _backend = backend ?? new Win32InputSynthesisBackend();
    }

    public HeldInputJournal HeldInputs => _heldInputs;

    public void ReleaseAllHeldInputs() => _heldInputs.ReleaseAll(_backend);

    public static (int NormalizedX, int NormalizedY) MapToVirtualScreenNormalized(
        int localX,
        int localY,
        DesktopMonitorBounds monitorBounds,
        DesktopMonitorBounds virtualScreenBounds)
    {
        if (!monitorBounds.ContainsLocalPoint(localX, localY))
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.RequestInvalid,
                "Input coordinates are outside the observed monitor bounds.");
        }

        var virtualX = monitorBounds.OriginX + localX;
        var virtualY = monitorBounds.OriginY + localY;

        var vOriginX = virtualScreenBounds.Width > 0 ? virtualScreenBounds.OriginX : monitorBounds.OriginX;
        var vOriginY = virtualScreenBounds.Height > 0 ? virtualScreenBounds.OriginY : monitorBounds.OriginY;
        var vWidth = virtualScreenBounds.Width > 0 ? virtualScreenBounds.Width : monitorBounds.Width;
        var vHeight = virtualScreenBounds.Height > 0 ? virtualScreenBounds.Height : monitorBounds.Height;

        var denomX = Math.Max(1, vWidth - 1);
        var denomY = Math.Max(1, vHeight - 1);

        var normX = (int)Math.Clamp(((long)(virtualX - vOriginX) * 65535L + (denomX / 2)) / denomX, 0L, 65535L);
        var normY = (int)Math.Clamp(((long)(virtualY - vOriginY) * 65535L + (denomY / 2)) / denomY, 0L, 65535L);
        return (normX, normY);
    }

    public object ExecuteAction(
        JsonElement body,
        Guid currentGeneration,
        int currentSessionId,
        DateTimeOffset? now = null)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Action body must be a JSON object.");
        }

        var observationId = ReadRequiredUuid(body, "observationID");
        var observed = _observations.Consume(observationId, currentGeneration, currentSessionId, now);

        return ExecuteActionBody(body, observed.MonitorBounds);
    }

    /// <summary>
    /// Executes direct human viewport input against the active monitor bounds without requiring or
    /// modifying an AI single-use ObservationLedger entry, while still enforcing generation binding,
    /// optional frame-dimension matching, coordinate bounds, and HeldInputJournal tracking.
    /// </summary>
    public object ExecuteManualInput(
        JsonElement body,
        DesktopMonitorBounds currentMonitorBounds)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Manual input body must be a JSON object.");
        }

        if (currentMonitorBounds.Width <= 0 || currentMonitorBounds.Height <= 0)
        {
            throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "Active monitor bounds are unavailable.");
        }

        ValidateOptionalFrameDimensions(body, currentMonitorBounds);
        return ExecuteActionBody(body, currentMonitorBounds);
    }

    private object ExecuteActionBody(JsonElement body, DesktopMonitorBounds monitorBounds)
    {
        var kind = ReadRequiredString(body, "kind", maxLength: 32);
        _backend.BindToInputDesktop();

        switch (kind)
        {
            case "pointerMove":
            {
                var (x, y) = ReadRequiredPoint(body);
                MovePointer(x, y, monitorBounds);
                break;
            }

            case "click":
            {
                if (TryReadOptionalPoint(body, out var x, out var y))
                {
                    MovePointer(x, y, monitorBounds);
                }

                var button = ReadMouseButton(body);
                ClickButton(button);
                break;
            }

            case "doubleClick":
            {
                if (TryReadOptionalPoint(body, out var x, out var y))
                {
                    MovePointer(x, y, monitorBounds);
                }

                var button = ReadMouseButton(body);
                ClickButton(button);
                ClickButton(button);
                break;
            }

            case "pointerButton":
            {
                if (TryReadOptionalPoint(body, out var x, out var y))
                {
                    MovePointer(x, y, monitorBounds);
                }

                var button = ReadMouseButton(body);
                var pressed = ReadRequiredBoolean(body, "pressed");
                _backend.SendMouseButton(button, pressed);
                _heldInputs.RecordMouseButton(button, pressed);
                break;
            }

            case "scroll":
            {
                if (TryReadOptionalPoint(body, out var x, out var y))
                {
                    MovePointer(x, y, monitorBounds);
                }

                var delta = ReadOptionalInt32(body, "delta") ?? 0;
                if (delta is < -12_000 or > 12_000)
                {
                    throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Scroll delta is out of range.");
                }

                if (delta != 0)
                {
                    _backend.SendMouseWheel(delta);
                }

                break;
            }

            case "key":
            {
                var vk = ReadVirtualKey(body, "virtualKey");
                var pressed = ReadRequiredBoolean(body, "pressed");
                _backend.SendVirtualKey(vk, pressed);
                _heldInputs.RecordKey(vk, pressed);
                break;
            }

            case "keyChord":
            {
                var chord = ReadVirtualKeyArray(body, "virtualKeys");
                if (IsCtrlAltDeleteChord(chord))
                {
                    _backend.SendSecureAttentionSequence();
                }
                else
                {
                    for (var i = 0; i < chord.Length; i++)
                    {
                        _backend.SendVirtualKey(chord[i], pressed: true);
                        _heldInputs.RecordKey(chord[i], pressed: true);
                    }

                    for (var i = chord.Length - 1; i >= 0; i--)
                    {
                        _backend.SendVirtualKey(chord[i], pressed: false);
                        _heldInputs.RecordKey(chord[i], pressed: false);
                    }
                }

                break;
            }

            case "text":
            {
                var text = ReadRequiredString(body, "text", maxLength: MaximumTextCodeUnits);
                _backend.SendUnicodeCharacters(text.AsSpan());
                break;
            }

            case "secureAttention":
            {
                _backend.SendSecureAttentionSequence();
                break;
            }

            default:
                throw new DesktopOperationException(DesktopErrorCodes.OperationUnsupported, "Unsupported desktop input action kind.");
        }

        return new { accepted = true };
    }

    private static void ValidateOptionalFrameDimensions(JsonElement body, DesktopMonitorBounds monitorBounds)
    {
        var hasWidth = body.TryGetProperty("frameWidth", out var widthProp) && widthProp.ValueKind != JsonValueKind.Null;
        var hasHeight = body.TryGetProperty("frameHeight", out var heightProp) && heightProp.ValueKind != JsonValueKind.Null;
        if (!hasWidth && !hasHeight)
        {
            return;
        }

        if (!hasWidth || !hasHeight
            || !TryGetExactInt32(widthProp, out var frameWidth)
            || !TryGetExactInt32(heightProp, out var frameHeight)
            || frameWidth <= 0
            || frameHeight <= 0)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.RequestInvalid,
                "Both positive integer 'frameWidth' and 'frameHeight' must be supplied together.");
        }

        var (expectedWidth, expectedHeight) = DesktopMonitorDescriptor.NormalizeEvenDimensions(
            monitorBounds.Width,
            monitorBounds.Height);
        if (frameWidth != expectedWidth || frameHeight != expectedHeight)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.SessionChanged,
                "Manual input frame dimensions do not match the active monitor.");
        }
    }

    public object FillCredential(
        JsonElement body,
        Guid currentGeneration,
        int currentSessionId,
        Func<string> getCurrentDesktop,
        DateTimeOffset? now = null) =>
        FillCredentialCore(body, currentGeneration, currentSessionId, getCurrentDesktop, now, onBuffersInspected: null);

    internal object FillCredentialCore(
        JsonElement body,
        Guid currentGeneration,
        int currentSessionId,
        Func<string> getCurrentDesktop,
        DateTimeOffset? now,
        Action<byte[], char[]>? onBuffersInspected)
    {
        ArgumentNullException.ThrowIfNull(getCurrentDesktop);
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "fillCredential body must be a JSON object.");
        }

        var observationId = ReadRequiredUuid(body, "observationID");
        var purpose = ReadRequiredString(body, "purpose", maxLength: 32);
        if (purpose is not ("login" or "elevation"))
        {
            // Consume observation even on invalid purpose so failed credential calls never allow replay.
            _ = _observations.Consume(observationId, currentGeneration, currentSessionId, now);
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "fillCredential purpose must be 'login' or 'elevation'.");
        }

        _ = ReadRequiredString(body, "credentialRef", maxLength: 256);
        var secretBase64 = ReadRequiredString(body, "secretBase64", maxLength: ((MaximumCredentialUtf8Bytes + 2) / 3) * 4);

        // Single-use atomic observation consumption BEFORE desktop verification or injection.
        _ = _observations.Consume(observationId, currentGeneration, currentSessionId, now);

        var requiredDesktop = purpose == "login" ? "winlogon" : "secure";
        var actualDesktop = getCurrentDesktop();
        if (!string.Equals(actualDesktop, requiredDesktop, StringComparison.Ordinal))
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.CredentialDesktopMismatch,
                "Active Windows input desktop does not match the credential fill purpose.");
        }

        var utf8Buffer = new byte[MaximumCredentialUtf8Bytes];
        var charBuffer = new char[MaximumCredentialUtf8Bytes];
        try
        {
            if (!Convert.TryFromBase64String(secretBase64, utf8Buffer, out var utf8Length)
                || utf8Length <= 0
                || utf8Length > MaximumCredentialUtf8Bytes)
            {
                throw new DesktopOperationException(DesktopErrorCodes.CredentialInvalid, "Credential payload is invalid.");
            }

            int charCount;
            try
            {
                charCount = StrictUtf8.GetChars(utf8Buffer, 0, utf8Length, charBuffer, 0);
            }
            catch (DecoderFallbackException ex)
            {
                throw new DesktopOperationException(DesktopErrorCodes.CredentialInvalid, "Credential payload is not valid UTF-8.", ex);
            }

            if (charCount <= 0)
            {
                throw new DesktopOperationException(DesktopErrorCodes.CredentialInvalid, "Credential secret must not be empty.");
            }

            for (var i = 0; i < charCount; i++)
            {
                if (charBuffer[i] == '\0')
                {
                    throw new DesktopOperationException(DesktopErrorCodes.CredentialInvalid, "Credential secret cannot contain NUL.");
                }
            }

            _backend.BindToInputDesktop();
            _backend.SendUnicodeCharacters(charBuffer.AsSpan(0, charCount));

            const ushort VkReturn = 0x0D;
            _backend.SendVirtualKey(VkReturn, pressed: true);
            _backend.SendVirtualKey(VkReturn, pressed: false);

            return new { accepted = true };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8Buffer);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(charBuffer.AsSpan()));
            onBuffersInspected?.Invoke(utf8Buffer, charBuffer);
        }
    }

    private void MovePointer(int localX, int localY, DesktopMonitorBounds monitorBounds)
    {
        var virtualScreen = _backend.GetVirtualScreenBounds();
        var (normX, normY) = MapToVirtualScreenNormalized(localX, localY, monitorBounds, virtualScreen);
        _backend.SendMouseMoveNormalized(normX, normY);
    }

    private void ClickButton(DesktopMouseButton button)
    {
        _backend.SendMouseButton(button, pressed: true);
        _backend.SendMouseButton(button, pressed: false);
        _heldInputs.RecordMouseButton(button, pressed: false);
    }

    private static bool IsCtrlAltDeleteChord(ushort[] keys)
    {
        if (keys.Length != 3)
        {
            return false;
        }

        bool hasCtrl = false, hasAlt = false, hasDel = false;
        foreach (var k in keys)
        {
            if (k is 0x11 or 0xA2 or 0xA3)
            {
                hasCtrl = true;
            }
            else if (k is 0x12 or 0xA4 or 0xA5)
            {
                hasAlt = true;
            }
            else if (k == 0x2E)
            {
                hasDel = true;
            }
        }

        return hasCtrl && hasAlt && hasDel;
    }

    private static Guid ReadRequiredUuid(JsonElement body, string key)
    {
        var raw = ReadRequiredString(body, key, maxLength: 36);
        if (!DesktopEnvelopeWire.TryParseLowercaseUuid(raw, out var id) || id == Guid.Empty)
        {
            throw new DesktopOperationException(DesktopErrorCodes.ObservationInvalid, $"Property '{key}' must be a nonzero lowercase UUID.");
        }

        return id;
    }

    private static string ReadRequiredString(JsonElement body, string key, int maxLength)
    {
        if (!body.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is required.");
        }

        var value = prop.GetString();
        if (string.IsNullOrEmpty(value) || value.Length > maxLength || value.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is out of bounds.");
        }

        return value;
    }

    private static int ReadRequiredInt32(JsonElement body, string key)
    {
        if (!body.TryGetProperty(key, out var prop) || !TryGetExactInt32(prop, out var value))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return value;
    }

    private static int? ReadOptionalInt32(JsonElement body, string key)
    {
        if (!body.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (!TryGetExactInt32(prop, out var value))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return value;
    }

    private static bool TryGetExactInt32(JsonElement element, out int value)
    {
        if (element.ValueKind != JsonValueKind.Number)
        {
            value = 0;
            return false;
        }

        var raw = element.GetRawText();
        foreach (var ch in raw)
        {
            if (ch is '.' or 'e' or 'E')
            {
                value = 0;
                return false;
            }
        }

        return element.TryGetInt32(out value);
    }

    private static bool ReadRequiredBoolean(JsonElement body, string key)
    {
        if (!body.TryGetProperty(key, out var prop) || prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be a boolean.");
        }

        return prop.GetBoolean();
    }

    private static (int X, int Y) ReadRequiredPoint(JsonElement body) =>
        (ReadRequiredInt32(body, "x"), ReadRequiredInt32(body, "y"));

    private static bool TryReadOptionalPoint(JsonElement body, out int x, out int y)
    {
        var hasX = body.TryGetProperty("x", out var propX) && propX.ValueKind != JsonValueKind.Null;
        var hasY = body.TryGetProperty("y", out var propY) && propY.ValueKind != JsonValueKind.Null;
        if (!hasX && !hasY)
        {
            x = 0;
            y = 0;
            return false;
        }

        if (!hasX || !hasY || propX.ValueKind != JsonValueKind.Number || propY.ValueKind != JsonValueKind.Number
            || !propX.TryGetInt32(out x) || !propY.TryGetInt32(out y))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Both integer 'x' and 'y' must be supplied together.");
        }

        return true;
    }

    private static DesktopMouseButton ReadMouseButton(JsonElement body)
    {
        if (!body.TryGetProperty("button", out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return DesktopMouseButton.Left;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Mouse button must be a string.");
        }

        return prop.GetString() switch
        {
            "left" => DesktopMouseButton.Left,
            "right" => DesktopMouseButton.Right,
            "middle" => DesktopMouseButton.Middle,
            _ => throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Mouse button must be 'left', 'right', or 'middle'."),
        };
    }

    private static ushort ReadVirtualKey(JsonElement body, string key)
    {
        var raw = ReadRequiredInt32(body, key);
        if (raw is < 1 or > 254)
        {
            throw new DesktopOperationException(DesktopErrorCodes.KeyUnsupported, "Virtual key code must be in 1..254.");
        }

        return (ushort)raw;
    }

    private static ushort[] ReadVirtualKeyArray(JsonElement body, string key)
    {
        if (!body.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.Array)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an array.");
        }

        var count = prop.GetArrayLength();
        if (count is < 1 or > MaximumChordKeys)
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "keyChord requires 1..8 virtual keys.");
        }

        var keys = new ushort[count];
        var index = 0;
        foreach (var item in prop.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out var vk) || vk is < 1 or > 254)
            {
                throw new DesktopOperationException(DesktopErrorCodes.KeyUnsupported, "Invalid virtual key in keyChord.");
            }

            keys[index++] = (ushort)vk;
        }

        return keys;
    }
}

public sealed class Win32InputSynthesisBackend : IInputSynthesisBackend
{
    private const uint InputMouse = 0;
    private const uint InputKeyboard = 1;

    private const uint MouseEventFMove = 0x0001;
    private const uint MouseEventFLeftDown = 0x0002;
    private const uint MouseEventFLeftUp = 0x0004;
    private const uint MouseEventFRightDown = 0x0008;
    private const uint MouseEventFRightUp = 0x0010;
    private const uint MouseEventFMiddleDown = 0x0020;
    private const uint MouseEventFMiddleUp = 0x0040;
    private const uint MouseEventFWheel = 0x0800;
    private const uint MouseEventFVirtualDesk = 0x4000;
    private const uint MouseEventFAbsolute = 0x8000;

    private const uint KeyEventFExtendedKey = 0x0001;
    private const uint KeyEventFKeyUp = 0x0002;
    private const uint KeyEventFUnicode = 0x0004;

    private const int SmXVirtualScreen = 76;
    private const int SmYVirtualScreen = 77;
    private const int SmCxVirtualScreen = 78;
    private const int SmCyVirtualScreen = 79;

    private readonly WindowsDesktopFollower? _desktopFollower;

    public Win32InputSynthesisBackend(WindowsDesktopFollower? desktopFollower = null)
    {
        _desktopFollower = desktopFollower;
    }

    public static int NativeInputStructSize => Marshal.SizeOf<Win32Input>();

    public DesktopMonitorBounds GetVirtualScreenBounds()
    {
        var x = GetSystemMetrics(SmXVirtualScreen);
        var y = GetSystemMetrics(SmYVirtualScreen);
        var w = GetSystemMetrics(SmCxVirtualScreen);
        var h = GetSystemMetrics(SmCyVirtualScreen);
        if (w <= 0 || h <= 0)
        {
            w = Math.Max(1, GetSystemMetrics(0));
            h = Math.Max(1, GetSystemMetrics(1));
            x = 0;
            y = 0;
        }

        return new DesktopMonitorBounds(x, y, w, h);
    }

    public void BindToInputDesktop() => _desktopFollower?.BindCurrentThreadToInputDesktop();

    public void SendMouseMoveNormalized(int normalizedX, int normalizedY)
    {
        var input = new Win32Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput
                {
                    Dx = Math.Clamp(normalizedX, 0, 65535),
                    Dy = Math.Clamp(normalizedY, 0, 65535),
                    Flags = MouseEventFMove | MouseEventFAbsolute | MouseEventFVirtualDesk,
                },
            },
        };
        DispatchSingle(in input);
    }

    public void SendMouseButton(DesktopMouseButton button, bool pressed)
    {
        var flags = (button, pressed) switch
        {
            (DesktopMouseButton.Left, true) => MouseEventFLeftDown,
            (DesktopMouseButton.Left, false) => MouseEventFLeftUp,
            (DesktopMouseButton.Right, true) => MouseEventFRightDown,
            (DesktopMouseButton.Right, false) => MouseEventFRightUp,
            (DesktopMouseButton.Middle, true) => MouseEventFMiddleDown,
            (DesktopMouseButton.Middle, false) => MouseEventFMiddleUp,
            _ => throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, "Unsupported mouse button."),
        };

        var input = new Win32Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput { Flags = flags },
            },
        };
        DispatchSingle(in input);
    }

    public void SendMouseWheel(int delta)
    {
        var input = new Win32Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput
                {
                    MouseData = unchecked((uint)delta),
                    Flags = MouseEventFWheel,
                },
            },
        };
        DispatchSingle(in input);
    }

    public void SendVirtualKey(ushort virtualKey, bool pressed)
    {
        var scanCode = (ushort)(MapVirtualKeyW(virtualKey, 0) & 0xFFu);
        var flags = pressed ? 0u : KeyEventFKeyUp;
        if (IsExtendedVirtualKey(virtualKey))
        {
            flags |= KeyEventFExtendedKey;
        }

        var input = new Win32Input
        {
            Type = InputKeyboard,
            Union = new InputUnion
            {
                Keyboard = new KeybdInput
                {
                    VirtualKey = virtualKey,
                    ScanCode = scanCode,
                    Flags = flags,
                },
            },
        };
        DispatchSingle(in input);
    }

    public void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units)
    {
        if (utf16Units.IsEmpty)
        {
            return;
        }

        var inputs = new Win32Input[utf16Units.Length * 2];
        try
        {
            for (var i = 0; i < utf16Units.Length; i++)
            {
                var unit = utf16Units[i];
                inputs[i * 2] = new Win32Input
                {
                    Type = InputKeyboard,
                    Union = new InputUnion
                    {
                        Keyboard = new KeybdInput
                        {
                            VirtualKey = 0,
                            ScanCode = unit,
                            Flags = KeyEventFUnicode,
                        },
                    },
                };
                inputs[i * 2 + 1] = new Win32Input
                {
                    Type = InputKeyboard,
                    Union = new InputUnion
                    {
                        Keyboard = new KeybdInput
                        {
                            VirtualKey = 0,
                            ScanCode = unit,
                            Flags = KeyEventFUnicode | KeyEventFKeyUp,
                        },
                    },
                };
            }

            var sent = SendInput((uint)inputs.Length, inputs, NativeInputStructSize);
            if (sent != (uint)inputs.Length)
            {
                throw new DesktopOperationException(DesktopErrorCodes.InputFailed, "Win32 SendInput rejected unicode input.");
            }
        }
        finally
        {
            // Zero temporary INPUT structs as well because SendUnicodeCharacters is also used by fillCredential.
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(inputs.AsSpan()));
        }
    }

    public void SendSecureAttentionSequence()
    {
        try
        {
            SendSAS(asUser: false);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            throw new DesktopOperationException(DesktopErrorCodes.InputFailed, "sas.dll!SendSAS is unavailable.", ex);
        }
    }

    private static void DispatchSingle(in Win32Input input)
    {
        Win32Input[] batch = [input];
        var sent = SendInput(1u, batch, NativeInputStructSize);
        if (sent != 1u)
        {
            throw new DesktopOperationException(DesktopErrorCodes.InputFailed, "Win32 SendInput rejected input event.");
        }
    }

    private static bool IsExtendedVirtualKey(ushort vk) =>
        vk is (>= 0x21 and <= 0x28) // PGUP, PGDN, END, HOME, LEFT, UP, RIGHT, DOWN
            or 0x2D or 0x2E // INS, DEL
            or 0x5B or 0x5C or 0x5D // LWIN, RWIN, APPS
            or 0x6F // NUMPAD DIVIDE
            or 0x90 // NUMLOCK
            or 0xA3 or 0xA5; // RCTRL, RALT

    [StructLayout(LayoutKind.Sequential)]
    internal struct Win32Input
    {
        public uint Type;
        public InputUnion Union;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct InputUnion
    {
        [FieldOffset(0)]
        public MouseInput Mouse;

        [FieldOffset(0)]
        public KeybdInput Keyboard;

        [FieldOffset(0)]
        public HardwareInput Hardware;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MouseInput
    {
        public int Dx;
        public int Dy;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public IntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KeybdInput
    {
        public ushort VirtualKey;
        public ushort ScanCode;
        public uint Flags;
        public uint Time;
        public IntPtr ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct HardwareInput
    {
        public uint Msg;
        public ushort ParamL;
        public ushort ParamH;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint cInputs, [In] Win32Input[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    private static extern uint MapVirtualKeyW(uint uCode, uint uMapType);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("sas.dll", SetLastError = true)]
    private static extern void SendSAS([MarshalAs(UnmanagedType.Bool)] bool asUser);
}
