# External `JTS-Relay` Patch Guide for `desktop-v1` (`3.0.0-desktop.3`)

LAN Direct Mode embeds `desktop-v1` support directly inside `JTS.WindowsCompanion.AuthorityService` (`EmbeddedLanRelayServer`). If you also deploy the standalone cross-network [**`JTS-Relay`**](https://github.com/leixyou/JTS-Relay) service and want non-RDP **`Companion desktop`** (`desktop-v1`) over the Internet or across NATs, apply the minimal additive changes below to your `JTS-Relay` checkout.

---

## 1. `3.0.0-desktop.3` Relay Invariants

1. **Freeze `GET /v1/info`**: `GET /v1/info` **must** continue returning the exact 3-lane v1 payload `{"protocolVersion":1,"lanes":["control","file","rdp"]}` so older endpoints and strict v1 probes remain 100% compatible.
2. **Add `GET /v1/capabilities`**: advertise `"extensions": ["desktop-v1"]`, `"lanes": ["control", "file", "rdp", "desktop"]`, `"desktopMaximumBufferedBytes": 16384`, and `"desktopBytesPerSecond"` (default `4194304`).
3. **Admit `"desktop"` in `POST /v1/sessions` & `GET /v1/channel`**:
   - Accept `"desktop"` alongside `"control" | "file" | "rdp"` when issuing one-use peer-scoped session tickets, while preserving the reserved `"control"` lane slot so desktop streaming can never starve control or revocation traffic.
   - Forward WebSocket binary frames in bounded `<= 16384`-byte chunks with an independent per-session token-bucket pacer (`DesktopBytesPerSecond`). **Never drop opaque WebSocket chunks** at the relay layer (dropping ciphertext corrupts the inner pinned mutual-TLS `SslStream`; frame dropping happens prior to H.264 encoding inside Windows `DesktopPriorityChannel`).

---

## 2. Ready-to-Apply C# Diffs for `JTS-Relay`

### A. `RelayOptions.cs`

Add the `desktop-v1` buffer and pacing options:

```diff
 public sealed class RelayOptions
 {
+    /// <summary>Maximum per-direction relay chunk buffer for desktop-v1 (fixed 16 KiB, no application backlog queue).</summary>
+    public const int DesktopMaximumBufferedBytes = 16 * 1024;
+
+    /// <summary>Per-session sustained pacing limit for the desktop lane (default: 4 MiB/s = 32 Mbps).</summary>
+    public int DesktopBytesPerSecond { get; set; } = 4 * 1024 * 1024;
+
+    /// <summary>Maximum concurrent desktop sessions per device (primary stream + interactive user session lane).</summary>
+    public int MaxDesktopSessionsPerDevice { get; set; } = 2;
 }
```

### B. `RelayEndpoints.cs`

Keep `/v1/info` untouched and map `/v1/capabilities`:

```diff
 app.MapGet("/v1/info", () => Results.Json(new
 {
     protocolVersion = 1,
     lanes = new[] { "control", "file", "rdp" }
 }));

+app.MapGet("/v1/capabilities", (RelayOptions options) => Results.Json(new
+{
+    protocolVersion = 1,
+    extensions = new[] { "desktop-v1" },
+    lanes = new[] { "control", "file", "rdp", "desktop" },
+    desktopMaximumBufferedBytes = RelayOptions.DesktopMaximumBufferedBytes,
+    desktopBytesPerSecond = Math.Clamp(options.DesktopBytesPerSecond, 65_536, 67_108_864)
+}));
```

### C. `SessionCoordinator.cs` & `RelaySession.cs`

Allow `"desktop"` sessions, keep `"control"` slot reservation intact, and pace `"desktop"` chunks at 16 KiB without dropping frames:

```diff
-if (request.Lane is not ("control" or "file" or "rdp"))
+if (request.Lane is not ("control" or "file" or "rdp" or "desktop"))
 {
     return RelayProblem.BadRequest("RELAY_LANE_INVALID");
 }

 // Reserve at least one slot per device for "control" so file/rdp/desktop lanes never starve control/revocation.
 if (!string.Equals(request.Lane, "control", StringComparison.Ordinal)
     && activeNonControlSessionsForPeer >= options.MaxSessionsPerDevice - 1)
 {
     return RelayProblem.TooManyRequests("RELAY_SESSION_LIMIT_EXCEEDED");
 }

+if (string.Equals(request.Lane, "desktop", StringComparison.Ordinal)
+    && activeDesktopSessionsForOwner >= options.MaxDesktopSessionsPerDevice)
+{
+    return RelayProblem.TooManyRequests("RELAY_DESKTOP_SESSION_LIMIT_EXCEEDED");
+}
```

And in the WebSocket channel pump (`RelaySession.cs`):

```csharp
public sealed class DesktopTokenBucketPacer
{
    private readonly double _bytesPerSecond;
    private readonly double _burstBytes;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private double _tokens;
    private DateTimeOffset _lastRefill;

    public DesktopTokenBucketPacer(int bytesPerSecond, TimeProvider? clock = null)
    {
        _bytesPerSecond = Math.Max(65_536, bytesPerSecond);
        _burstBytes = Math.Max(RelayOptions.DesktopMaximumBufferedBytes * 4, _bytesPerSecond * 0.25);
        _clock = clock ?? TimeProvider.System;
        _tokens = _burstBytes;
        _lastRefill = _clock.GetUtcNow();
    }

    public async ValueTask PaceAsync(int byteCount, CancellationToken cancellationToken)
    {
        if (byteCount <= 0) return;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var now = _clock.GetUtcNow();
            var elapsed = (now - _lastRefill).TotalSeconds;
            if (elapsed > 0)
            {
                _tokens = Math.Min(_burstBytes, _tokens + elapsed * _bytesPerSecond);
                _lastRefill = now;
            }

            if (_tokens >= byteCount)
            {
                _tokens -= byteCount;
                return;
            }

            var deficit = byteCount - _tokens;
            _tokens = 0;
            var delaySeconds = deficit / _bytesPerSecond;
            _lastRefill = now.AddSeconds(delaySeconds);
            await Task.Delay(TimeSpan.FromSeconds(delaySeconds), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }
}
```

Pump each WebSocket direction with a fixed `new byte[16384]` buffer (`RelayOptions.DesktopMaximumBufferedBytes`):

```csharp
var buffer = new byte[RelayOptions.DesktopMaximumBufferedBytes];
while (!cancellationToken.IsCancellationRequested && source.State == WebSocketState.Open)
{
    var received = await source.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
    if (received.MessageType == WebSocketMessageType.Close)
        break;
    if (received.MessageType != WebSocketMessageType.Binary)
        throw new InvalidOperationException("RELAY_BINARY_FRAME_REQUIRED");

    if (desktopPacer is not null)
        await desktopPacer.PaceAsync(received.Count, cancellationToken).ConfigureAwait(false);

    await destination.SendAsync(
        buffer.AsMemory(0, received.Count),
        WebSocketMessageType.Binary,
        received.EndOfMessage,
        cancellationToken).ConfigureAwait(false);
}
```

---

## 3. Verification Checklist

After deploying the updated `JTS-Relay`, verify both endpoints before pairing or switching a device to `Companion desktop`:

```sh
# 1. /v1/info remains frozen at 3 lanes:
curl -sk https://relay.example.com:8443/v1/info
# Expected: {"protocolVersion":1,"lanes":["control","file","rdp"]}

# 2. /v1/capabilities advertises desktop-v1 and the 4th desktop lane:
curl -sk https://relay.example.com:8443/v1/capabilities
# Expected: {"protocolVersion":1,"extensions":["desktop-v1"],"lanes":["control","file","rdp","desktop"],"desktopMaximumBufferedBytes":16384,"desktopBytesPerSecond":4194304}
```
