namespace JTS.WindowsCompanion.Control;

public sealed partial class CompanionRelayControlService
{
    public async ValueTask DrainRevokedPeerAsync(string owner, CancellationToken token = default)
    {
        await _pairingLifecycle.WaitAsync(token).ConfigureAwait(false);
        try
        {
            Task[] sessions;
            Guid? pairingId;
            bool brokerAlreadyDrained;
            lock (_gate)
            {
                if (!PeerAwaitingActivation(owner)) throw new ControlProtocolException("CONTROL_PAIRING_NOT_REVOKED");
                sessions = _active.Values.Where(c => c.Owner == owner).Select(c => c.Finished.Task).ToArray();
                pairingId = _revokedPairingIds.GetValueOrDefault(owner);
                brokerAlreadyDrained = _desktopBrokerDrainedPeers.Contains(owner);
            }
            await Task.WhenAll(sessions).WaitAsync(TimeSpan.FromSeconds(5), token).ConfigureAwait(false);
            await _host.DrainRevokedPeerAsync(owner, token).ConfigureAwait(false);
            if (_desktopBroker is not null && !brokerAlreadyDrained)
            {
                await _desktopBroker.RevokeAndDrainOwnerAsync(owner, pairingId, token).ConfigureAwait(false);
                lock (_gate)
                {
                    if (PeerAwaitingActivation(owner) && _revokedPairingIds.GetValueOrDefault(owner) == pairingId)
                        _desktopBrokerDrainedPeers.Add(owner);
                }
            }
        }
        finally { _pairingLifecycle.Release(); }
    }
}
