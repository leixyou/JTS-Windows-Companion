using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.Desktop.Capture;

public interface IDesktopEnvironmentProbe
{
    int GetActiveConsoleSessionId();

    IReadOnlyList<DesktopSessionSummary> EnumerateSessions();

    /// <summary>
    /// Samples the active input desktop for the given Windows session and, when running inside that session,
    /// binds the calling thread to that input desktop via SetThreadDesktop when bindCallingThread is true.
    /// </summary>
    DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread);
}

public sealed record DesktopTransitionSnapshot(
    Guid Generation,
    int SessionId,
    string Status,
    string Desktop,
    string? SelectedMonitorId,
    IReadOnlyList<DesktopMonitorDescriptor> Monitors,
    bool Streaming,
    string? ErrorCode)
{
    public DesktopWireStateObject ToWireStateObject() => new(
        Status: Status,
        Desktop: Desktop,
        SelectedMonitorId: SelectedMonitorId,
        Monitors: Monitors,
        Streaming: Streaming,
        Capabilities: new DesktopCapabilitiesInfo(),
        ErrorCode: ErrorCode);
}

public sealed record DesktopTransitionResult(
    bool RotatedGeneration,
    DesktopTransitionSnapshot Snapshot,
    DesktopEnvelope? StateEnvelope);

/// <summary>
/// Tracks active Windows session, input desktop ("Default", "Winlogon", UAC "Secure"), and monitor topology.
/// Any desktop switch, sessionId change, or monitor topology/selection change rotates a fresh generation UUID,
/// invokes the invalidation callback (to clear observations, release held inputs, and reset the H.264 encoder),
/// and emits a kind:"state" envelope.
/// </summary>
public sealed class WindowsDesktopFollower
{
    private readonly object _gate = new();
    private readonly IDesktopEnvironmentProbe _probe;
    private readonly Action? _onGenerationRotated;

    private Guid _generation;
    private int _sessionId;
    private string _status = "unavailable";
    private string _desktop = "unavailable";
    private string? _selectedMonitorId;
    private IReadOnlyList<DesktopMonitorDescriptor> _monitors = [];
    private bool _streaming;
    private string? _errorCode;
    private bool _initialized;

    public WindowsDesktopFollower(
        IDesktopEnvironmentProbe? probe = null,
        int? initialSessionId = null,
        Action? onGenerationRotated = null)
    {
        _probe = probe ?? Win32DesktopEnvironmentProbe.Instance;
        _onGenerationRotated = onGenerationRotated;
        _generation = Guid.NewGuid();
        _sessionId = initialSessionId ?? Math.Max(0, _probe.GetActiveConsoleSessionId());
    }

    public Guid Generation
    {
        get { lock (_gate) { return _generation; } }
    }

    public int SessionId
    {
        get { lock (_gate) { return _sessionId; } }
    }

    public DesktopTransitionSnapshot CurrentSnapshot
    {
        get
        {
            lock (_gate)
            {
                return BuildSnapshotLocked();
            }
        }
    }

    public static (string Status, string Desktop, string? ErrorCode) MapDesktopState(DesktopEnvironmentSample sample)
    {
        ArgumentNullException.ThrowIfNull(sample);
        if (!sample.Available || string.IsNullOrWhiteSpace(sample.RawDesktopName))
        {
            return ("unavailable", "unavailable", sample.ErrorCode ?? DesktopErrorCodes.Unavailable);
        }

        var raw = sample.RawDesktopName.Trim();
        if (sample.IsUacPromptActive || string.Equals(raw, "Secure", StringComparison.OrdinalIgnoreCase))
        {
            return ("uac", "secure", null);
        }

        if (string.Equals(raw, "Winlogon", StringComparison.OrdinalIgnoreCase))
        {
            return sample.HasInteractiveUser
                ? ("locked", "winlogon", null)
                : ("waitingForLogin", "winlogon", null);
        }

        if (string.Equals(raw, "Default", StringComparison.OrdinalIgnoreCase))
        {
            return sample.HasInteractiveUser
                ? ("ready", "default", null)
                : ("waitingForLogin", "default", null);
        }

        // Any non-Default, non-Winlogon Windows desktop created for credential/elevation isolation is treated as secure UAC.
        return ("uac", "secure", null);
    }

    public IReadOnlyList<DesktopSessionSummary> EnumerateSessions() => _probe.EnumerateSessions();

    public void SetStreaming(bool streaming)
    {
        lock (_gate)
        {
            _streaming = streaming;
        }
    }

    public DesktopTransitionResult Refresh(
        IReadOnlyList<DesktopMonitorDescriptor> currentMonitors,
        string? selectedMonitorId,
        bool bindCallingThread = false)
    {
        ArgumentNullException.ThrowIfNull(currentMonitors);

        int sessionIdToProbe;
        lock (_gate)
        {
            sessionIdToProbe = _sessionId;
        }

        var sample = _probe.ProbeInputDesktop(sessionIdToProbe, bindCallingThread);
        var (mappedStatus, mappedDesktop, mappedError) = MapDesktopState(sample);
        if (currentMonitors.Count == 0 && mappedStatus == "ready")
        {
            mappedStatus = "unavailable";
            mappedError ??= DesktopErrorCodes.Unavailable;
        }

        var effectiveSelectedMonitor = ResolveSelectedMonitorId(currentMonitors, selectedMonitorId);

        var rotated = false;
        DesktopTransitionSnapshot snapshot;
        lock (_gate)
        {
            if (!_initialized)
            {
                _initialized = true;
                _status = mappedStatus;
                _desktop = mappedDesktop;
                _errorCode = mappedError;
                _monitors = currentMonitors.ToArray();
                _selectedMonitorId = effectiveSelectedMonitor;
                snapshot = BuildSnapshotLocked();
                return new DesktopTransitionResult(RotatedGeneration: false, snapshot, StateEnvelope: null);
            }

            var topologyChanged = !MonitorsEqual(_monitors, currentMonitors)
                || !string.Equals(_selectedMonitorId, effectiveSelectedMonitor, StringComparison.Ordinal);
            var desktopChanged = !string.Equals(_status, mappedStatus, StringComparison.Ordinal)
                || !string.Equals(_desktop, mappedDesktop, StringComparison.Ordinal);

            _status = mappedStatus;
            _desktop = mappedDesktop;
            _errorCode = mappedError;
            _monitors = currentMonitors.ToArray();
            _selectedMonitorId = effectiveSelectedMonitor;

            if (topologyChanged || desktopChanged)
            {
                _generation = Guid.NewGuid();
                rotated = true;
            }

            snapshot = BuildSnapshotLocked();
        }

        if (!rotated)
        {
            return new DesktopTransitionResult(RotatedGeneration: false, snapshot, StateEnvelope: null);
        }

        _onGenerationRotated?.Invoke();
        var stateEnvelope = DesktopEnvelope.CreateState(
            snapshot.Generation,
            snapshot.SessionId,
            new DesktopWireStateEnvelopeBody(snapshot.ToWireStateObject()));
        return new DesktopTransitionResult(RotatedGeneration: true, snapshot, stateEnvelope);
    }

    public DesktopTransitionResult SelectSession(
        int targetSessionId,
        IReadOnlyList<DesktopMonitorDescriptor> currentMonitors,
        string? selectedMonitorId,
        bool bindCallingThread = false)
    {
        if (targetSessionId < 0)
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionNotFound, "Session ID must be non-negative.");
        }

        var available = _probe.EnumerateSessions();
        if (available.Count > 0 && available.All(s => s.SessionId != targetSessionId))
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionNotFound, $"Windows session {targetSessionId} was not found.");
        }

        var sample = _probe.ProbeInputDesktop(targetSessionId, bindCallingThread);
        var (mappedStatus, mappedDesktop, mappedError) = MapDesktopState(sample);
        var effectiveSelectedMonitor = ResolveSelectedMonitorId(currentMonitors, selectedMonitorId);

        var rotated = false;
        DesktopTransitionSnapshot snapshot;
        lock (_gate)
        {
            var changed = !_initialized
                || _sessionId != targetSessionId
                || !string.Equals(_status, mappedStatus, StringComparison.Ordinal)
                || !string.Equals(_desktop, mappedDesktop, StringComparison.Ordinal)
                || !MonitorsEqual(_monitors, currentMonitors)
                || !string.Equals(_selectedMonitorId, effectiveSelectedMonitor, StringComparison.Ordinal);

            _initialized = true;
            _sessionId = targetSessionId;
            _status = mappedStatus;
            _desktop = mappedDesktop;
            _errorCode = mappedError;
            _monitors = currentMonitors.ToArray();
            _selectedMonitorId = effectiveSelectedMonitor;

            if (changed)
            {
                _generation = Guid.NewGuid();
                rotated = true;
            }

            snapshot = BuildSnapshotLocked();
        }

        if (rotated)
        {
            _onGenerationRotated?.Invoke();
        }

        var envelope = DesktopEnvelope.CreateState(
            snapshot.Generation,
            snapshot.SessionId,
            new DesktopWireStateEnvelopeBody(snapshot.ToWireStateObject()));
        return new DesktopTransitionResult(rotated, snapshot, rotated ? envelope : null);
    }

    public bool BindCurrentThreadToInputDesktop()
    {
        int sessionId;
        lock (_gate)
        {
            sessionId = _sessionId;
        }

        var sample = _probe.ProbeInputDesktop(sessionId, bindCallingThread: true);
        return sample.Available;
    }

    private DesktopTransitionSnapshot BuildSnapshotLocked() => new(
        Generation: _generation,
        SessionId: _sessionId,
        Status: _status,
        Desktop: _desktop,
        SelectedMonitorId: _selectedMonitorId,
        Monitors: _monitors,
        Streaming: _streaming,
        ErrorCode: _errorCode);

    private static string? ResolveSelectedMonitorId(
        IReadOnlyList<DesktopMonitorDescriptor> monitors,
        string? requestedMonitorId)
    {
        if (monitors.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(requestedMonitorId))
        {
            var match = monitors.FirstOrDefault(m => string.Equals(m.Id, requestedMonitorId, StringComparison.Ordinal));
            if (match is not null)
            {
                return match.Id;
            }
        }

        var primary = monitors.FirstOrDefault(m => m.IsPrimary) ?? monitors[0];
        return primary.Id;
    }

    private static bool MonitorsEqual(
        IReadOnlyList<DesktopMonitorDescriptor> left,
        IReadOnlyList<DesktopMonitorDescriptor> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        for (var i = 0; i < left.Count; i++)
        {
            if (left[i] != right[i])
            {
                return false;
            }
        }

        return true;
    }
}

public sealed class Win32DesktopEnvironmentProbe : IDesktopEnvironmentProbe
{
    public static readonly Win32DesktopEnvironmentProbe Instance = new();

    private const int UoiName = 2;
    private const uint DesktopFullAccess =
        0x0001u | 0x0002u | 0x0004u | 0x0008u | 0x0010u | 0x0020u | 0x0040u | 0x0080u | 0x0100u;
    private const uint DesktopReadSwitchAccess = 0x0001u | 0x0080u | 0x0100u;

    private static readonly IntPtr WtsCurrentServerHandle = IntPtr.Zero;
    private const int WtsUserName = 5;
    private const long SessionMetadataCacheTtlMs = 250;

    private readonly ConcurrentDictionary<int, (long SampledTickMs, bool HasUser, bool IsUacActive)> _sessionMetadataCache = new();

    public int GetActiveConsoleSessionId()
    {
        var raw = WTSGetActiveConsoleSessionId();
        return raw == 0xFFFFFFFFu || raw > int.MaxValue
            ? Process.GetCurrentProcess().SessionId
            : (int)raw;
    }

    public IReadOnlyList<DesktopSessionSummary> EnumerateSessions()
    {
        var results = new List<DesktopSessionSummary>();
        var consoleSessionId = GetActiveConsoleSessionId();
        if (WTSEnumerateSessionsW(WtsCurrentServerHandle, 0, 1, out var sessionInfoPtr, out var count)
            && sessionInfoPtr != IntPtr.Zero)
        {
            try
            {
                var stride = Marshal.SizeOf<WtsSessionInfoW>();
                for (var i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WtsSessionInfoW>(IntPtr.Add(sessionInfoPtr, i * stride));
                    if (info.SessionId <= 0)
                    {
                        // Exclude Session 0 (non-interactive services session).
                        continue;
                    }

                    var station = string.IsNullOrWhiteSpace(info.WinStationName) ? null : info.WinStationName;
                    var stateName = MapWtsState(info.State);
                    if (info.State is WtsConnectStateClass.Listen or WtsConnectStateClass.Down or WtsConnectStateClass.Reset)
                    {
                        continue;
                    }

                    results.Add(new DesktopSessionSummary(
                        info.SessionId,
                        stateName,
                        station,
                        info.SessionId == consoleSessionId));
                }
            }
            finally
            {
                WTSFreeMemory(sessionInfoPtr);
            }
        }

        if (results.Count == 0 && consoleSessionId > 0)
        {
            results.Add(new DesktopSessionSummary(consoleSessionId, "active", "Console", IsConsole: true));
        }

        return results
            .OrderByDescending(s => s.IsConsole)
            .ThenBy(s => s.SessionId)
            .ToArray();
    }

    public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread)
    {
        var currentProcessSessionId = Process.GetCurrentProcess().SessionId;
        var (hasUser, isUacActive) = GetSessionMetadataCached(sessionId);

        if (sessionId != currentProcessSessionId)
        {
            // When probing a different session from a Session 0 broker before launching --session-host,
            // OpenInputDesktop cannot inspect another session's WinSta0 directly; infer baseline from WTS.
            var sessions = EnumerateSessions();
            var match = sessions.FirstOrDefault(s => s.SessionId == sessionId);
            if (match is null)
            {
                return new DesktopEnvironmentSample(false, null, hasUser, isUacActive, DesktopErrorCodes.SessionNotFound);
            }

            if (isUacActive)
            {
                return new DesktopEnvironmentSample(true, "Secure", hasUser, IsUacPromptActive: true);
            }

            return hasUser
                ? new DesktopEnvironmentSample(true, "Default", HasInteractiveUser: true)
                : new DesktopEnvironmentSample(true, "Winlogon", HasInteractiveUser: false);
        }

        var desktopHandle = OpenInputDesktop(0, inherit: false, DesktopFullAccess);
        if (desktopHandle == IntPtr.Zero)
        {
            desktopHandle = OpenInputDesktop(0, inherit: false, DesktopReadSwitchAccess);
        }

        if (desktopHandle == IntPtr.Zero)
        {
            return new DesktopEnvironmentSample(
                Available: false,
                RawDesktopName: null,
                HasInteractiveUser: hasUser,
                IsUacPromptActive: isUacActive,
                ErrorCode: DesktopErrorCodes.Unavailable);
        }

        try
        {
            var desktopName = ReadDesktopName(desktopHandle);
            if (string.IsNullOrWhiteSpace(desktopName))
            {
                return new DesktopEnvironmentSample(
                    Available: false,
                    RawDesktopName: null,
                    HasInteractiveUser: hasUser,
                    IsUacPromptActive: isUacActive,
                    ErrorCode: DesktopErrorCodes.Unavailable);
            }

            if (bindCallingThread)
            {
                _ = SetThreadDesktop(desktopHandle);
            }

            return new DesktopEnvironmentSample(
                Available: true,
                RawDesktopName: desktopName,
                HasInteractiveUser: hasUser,
                IsUacPromptActive: isUacActive,
                ErrorCode: null);
        }
        finally
        {
            _ = CloseDesktop(desktopHandle);
        }
    }

    private (bool HasUser, bool IsUacActive) GetSessionMetadataCached(int sessionId)
    {
        var nowTick = Environment.TickCount64;
        if (_sessionMetadataCache.TryGetValue(sessionId, out var cached)
            && nowTick - cached.SampledTickMs < SessionMetadataCacheTtlMs)
        {
            return (cached.HasUser, cached.IsUacActive);
        }

        var hasUser = SessionHasLoggedOnUser(sessionId);
        var isUacActive = IsConsentProcessActiveInSession(sessionId);
        _sessionMetadataCache[sessionId] = (nowTick, hasUser, isUacActive);
        return (hasUser, isUacActive);
    }

    private static string? ReadDesktopName(IntPtr desktopHandle)
    {
        _ = GetUserObjectInformationW(desktopHandle, UoiName, IntPtr.Zero, 0, out var neededBytes);
        var bufferBytes = Math.Max((int)neededBytes, 512);
        var ptr = Marshal.AllocHGlobal(bufferBytes);
        try
        {
            if (!GetUserObjectInformationW(desktopHandle, UoiName, ptr, (uint)bufferBytes, out _))
            {
                return null;
            }

            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static bool SessionHasLoggedOnUser(int sessionId)
    {
        if (sessionId <= 0)
        {
            return false;
        }

        if (!WTSQuerySessionInformationW(WtsCurrentServerHandle, sessionId, WtsUserName, out var buffer, out var bytesReturned)
            || buffer == IntPtr.Zero)
        {
            return sessionId == Process.GetCurrentProcess().SessionId
                && !string.IsNullOrWhiteSpace(Environment.UserName);
        }

        try
        {
            if (bytesReturned <= 2)
            {
                return false;
            }

            var userName = Marshal.PtrToStringUni(buffer);
            return !string.IsNullOrWhiteSpace(userName);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private static bool IsConsentProcessActiveInSession(int sessionId)
    {
        try
        {
            var processes = Process.GetProcessesByName("consent");
            try
            {
                foreach (var proc in processes)
                {
                    if (proc.SessionId == sessionId)
                    {
                        return true;
                    }
                }

                return false;
            }
            finally
            {
                foreach (var proc in processes)
                {
                    proc.Dispose();
                }
            }
        }
        catch
        {
            return false;
        }
    }

    private static string MapWtsState(WtsConnectStateClass state) => state switch
    {
        WtsConnectStateClass.Active => "active",
        WtsConnectStateClass.Connected => "connected",
        WtsConnectStateClass.ConnectQuery => "connecting",
        WtsConnectStateClass.Disconnected => "disconnected",
        _ => "inactive",
    };

    private enum WtsConnectStateClass
    {
        Active = 0,
        Connected = 1,
        ConnectQuery = 2,
        Shadow = 3,
        Disconnected = 4,
        Idle = 5,
        Listen = 6,
        Reset = 7,
        Down = 8,
        Init = 9,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WtsSessionInfoW
    {
        public int SessionId;

        [MarshalAs(UnmanagedType.LPWStr)]
        public string WinStationName;

        public WtsConnectStateClass State;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint desiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadDesktop(IntPtr desktop);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseDesktop(IntPtr desktop);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetUserObjectInformationW(
        IntPtr obj,
        int index,
        IntPtr info,
        uint length,
        out uint lengthNeeded);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSEnumerateSessionsW(
        IntPtr server,
        int reserved,
        int version,
        out IntPtr sessionInfo,
        out int count);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr server,
        int sessionId,
        int wtsInfoClass,
        out IntPtr buffer,
        out uint bytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
}
