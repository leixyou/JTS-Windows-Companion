namespace JTS.WindowsCompanion.Desktop.Capture;

public interface IScreenCapturer : IDisposable
{
    IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitors();

    DesktopMonitorDescriptor? SelectedMonitor { get; }

    DesktopMonitorDescriptor SelectMonitor(string monitorId);

    DesktopRawFrame CaptureFrame();
}
