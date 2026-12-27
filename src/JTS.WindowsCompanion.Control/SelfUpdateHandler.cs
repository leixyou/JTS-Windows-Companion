using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.Control;

/// <summary>
/// Handles signed GitHub Releases self-update status checks and zero-UAC apply requests on behalf
/// of authenticated control grants. Never grants arbitrary command elevation.
/// </summary>
public interface ISelfUpdateHandler
{
    Task<SelfUpdateStatusSnapshot> CheckUpdateAsync(CancellationToken cancellationToken);
    Task<SelfUpdateStatusSnapshot> ApplyUpdateAsync(CancellationToken cancellationToken);
}

public sealed class BrokerSelfUpdateHandler(IDesktopBrokerClient broker) : ISelfUpdateHandler
{
    private readonly IDesktopBrokerClient _broker = broker ?? throw new ArgumentNullException(nameof(broker));

    public Task<SelfUpdateStatusSnapshot> CheckUpdateAsync(CancellationToken cancellationToken)
        => _broker.CheckSelfUpdateAsync(cancellationToken);

    public Task<SelfUpdateStatusSnapshot> ApplyUpdateAsync(CancellationToken cancellationToken)
        => _broker.ApplySelfUpdateAsync(cancellationToken);
}
