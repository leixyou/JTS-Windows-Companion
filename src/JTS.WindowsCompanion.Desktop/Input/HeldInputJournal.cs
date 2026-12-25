namespace JTS.WindowsCompanion.Desktop.Input;

public enum DesktopMouseButton
{
    Left = 0,
    Right = 1,
    Middle = 2,
}

/// <summary>
/// Tracks all currently pressed virtual keys and mouse buttons for a desktop session
/// and synthesizes release events on disconnect, desktop/session switch, revocation, or lease expiry.
/// </summary>
public sealed class HeldInputJournal
{
    private readonly object _gate = new();
    private readonly List<ushort> _heldKeys = [];
    private readonly List<DesktopMouseButton> _heldButtons = [];

    public IReadOnlyList<ushort> HeldKeys
    {
        get
        {
            lock (_gate)
            {
                return _heldKeys.ToArray();
            }
        }
    }

    public IReadOnlyList<DesktopMouseButton> HeldMouseButtons
    {
        get
        {
            lock (_gate)
            {
                return _heldButtons.ToArray();
            }
        }
    }

    public void RecordKey(ushort virtualKey, bool pressed)
    {
        lock (_gate)
        {
            if (pressed)
            {
                if (!_heldKeys.Contains(virtualKey))
                {
                    _heldKeys.Add(virtualKey);
                }
            }
            else
            {
                _ = _heldKeys.Remove(virtualKey);
            }
        }
    }

    public void RecordMouseButton(DesktopMouseButton button, bool pressed)
    {
        lock (_gate)
        {
            if (pressed)
            {
                if (!_heldButtons.Contains(button))
                {
                    _heldButtons.Add(button);
                }
            }
            else
            {
                _ = _heldButtons.Remove(button);
            }
        }
    }

    public void ReleaseAll(IInputSynthesisBackend backend)
    {
        ArgumentNullException.ThrowIfNull(backend);

        DesktopMouseButton[] buttonsToRelease;
        ushort[] keysToRelease;

        lock (_gate)
        {
            if (_heldButtons.Count == 0 && _heldKeys.Count == 0)
            {
                return;
            }

            buttonsToRelease = _heldButtons.ToArray();
            keysToRelease = _heldKeys.ToArray();
            _heldButtons.Clear();
            _heldKeys.Clear();
        }

        try
        {
            backend.BindToInputDesktop();
        }
        catch
        {
            // Continue attempting release synthesis even if desktop rebind reports transient unavailability.
        }

        for (var i = buttonsToRelease.Length - 1; i >= 0; i--)
        {
            try
            {
                backend.SendMouseButton(buttonsToRelease[i], pressed: false);
            }
            catch
            {
                // Best-effort release so one failure does not leave remaining keys stuck.
            }
        }

        for (var i = keysToRelease.Length - 1; i >= 0; i--)
        {
            try
            {
                backend.SendVirtualKey(keysToRelease[i], pressed: false);
            }
            catch
            {
                // Best-effort release.
            }
        }
    }

    public void ClearWithoutSending()
    {
        lock (_gate)
        {
            _heldButtons.Clear();
            _heldKeys.Clear();
        }
    }
}
