# JTS Companion LAN Direct Protocol (`jts-direct-v1` / `jts-direct-enroll-v1`)

This document specifies the Mac-side LAN Direct transport and pairing contract implemented in `JTS-Terminal-2.0` (`Packages/JTSCompanionTransport`) so `JTS-Windows-Companion` can interoperate over a local network without an HTTPS relay.

## 1. Transport Overview

- **Default TCP port**: `49872` (configurable `1..65535`).
- **Address scheme on Mac**: `direct://<host>:<port>` (e.g. `direct://192.168.10.20:49872` or `direct://[fe80::1]:49872`).
- **TLS policy**:
  - Default: TLS 1.3 (`allowWindows10TLS12 = false`).
  - Explicit Windows 10 compatibility mode: TLS 1.2 (`allowWindows10TLS12 = true`).
  - No public CA/PKI trust is used; endpoints authenticate via pinned P-256 SubjectPublicKeyInfo (SPKI) fingerprints (`deviceId = lowercase hex SHA-256(DER SPKI)`).
- **Domain-separated ALPNs**:
  - `jts-direct-v1`: Paired lane connections (`control`, `file`, `rdp`, `desktop`), mutual TLS required (both client and server verify pinned SPKI).
  - `jts-direct-enroll-v1`: Short-lived LAN direct pairing enrollment, server certificate pinned to the invitation's `companionSpkiBase64`; client certificate is optional on TLS layer (`requirePeerCert = false` on server) because client identity is proved inside TLS via HMAC-SHA256 + P-256 ECDSA signature.
- **Desktop authorization authority origin**: `direct://local` (replaces relay HTTPS origin inside `DesktopGrant` / desktop lane authorization when connected over LAN Direct).

## 2. Unauthenticated TCP Preamble (`JTSD`)

Every TCP connection begins with an 8-byte header followed by UTF-8 JSON (strict keys, max 1024 bytes):

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| `0` | 4 | Magic | ASCII `"JTSD"` (`0x4A 0x54 0x53 0x44`) |
| `4` | 1 | Version | `0x01` |
| `5` | 1 | Kind | `0x01` = Lane (`jts-direct-v1`), `0x02` = Enroll (`jts-direct-enroll-v1`) |
| `6` | 2 | Length | Big-endian `uint16` byte length of JSON body (`1..1024`) |
| `8` | `Length` | Body | UTF-8 JSON object |

The preamble is a routing hint only and is never trusted without inner TLS SPKI verification and encrypted binding checks.

### Kind `1` — Lane Preamble (`DirectLanePreamble`)

```json
{
  "sessionId": "<lowercase uuid>",
  "lane": "control",
  "controllerDeviceId": "<64-hex sha256(controller spki)>",
  "companionDeviceId": "<64-hex sha256(companion spki)>"
}
```

Valid `lane` values: `"control"`, `"file"`, `"rdp"`, `"desktop"`.

Immediately after the preamble, both sides run pinned mutual TLS with `ALPN = jts-direct-v1`, followed by the exact same inner encrypted `CompanionLaneBinding` handshake and lane protocols (`control-v1`, `file-v1`, `rdp-v1`, `desktop-v1`) used on the relay route (non-control lanes send `CompanionLaneAuthorization` with the lane's `grantId`).

### Kind `2` — Enroll Preamble (`DirectEnrollPreamble`)

```json
{
  "invitationId": "<lowercase non-zero uuid>",
  "companionDeviceId": "<64-hex sha256(companion spki)>"
}
```

Immediately after the preamble, both sides run TLS with `ALPN = jts-direct-enroll-v1` (Mac pins server SPKI to `companionSpkiBase64` from the invitation).

## 3. Direct Pairing Invitation Code (`jtswin://pair/...`)

Windows generates a short-lived invitation code prefixed with `jtswin://pair/` followed by unpadded Base64URL-encoded UTF-8 JSON (max 4096 bytes total, sorted keys, exact required keys):

```json
{
  "allowWindows10TLS12": false,
  "companionDeviceId": "<64-hex sha256(companion spki)>",
  "companionSpkiBase64": "<standard base64 DER P-256 SPKI>",
  "expiresAtUnixSeconds": 1800000300,
  "host": "192.168.10.20",
  "invitationId": "<lowercase non-zero uuid>",
  "name": "Workstation",
  "port": 49872,
  "secretBase64": "<standard base64 32-byte random secret>",
  "version": 1
}
```

Mac also accepts `jtsmac://pair/...` in the same unified UI modal and routes it exclusively to the isolated Mac Companion desktop stack (never to Windows Companion or MCP).

### 3.1 Bonjour / mDNS Zero-Paste Auto-Discovery (`_jts-direct._tcp.local.`)

When LAN Direct Mode is active, Windows advertises `_jts-direct._tcp.local.` over RFC 6762 / RFC 6763 DNS-SD mDNS (`224.0.0.251:5353`, UDP) on every active private-LAN IPv4 interface (`ExclusiveAddressUse = false`, `SO_REUSEADDR = true`) so Mac `JTS-Terminal-2.0` can discover and pair without copying or pasting any invitation code:

- **DNS Records** (TTL `120` seconds; cache-flush bit `0x8000` set on unique `SRV`, `TXT`, and `A` records; `TTL = 0` goodbye multicast emitted on clean service stop):
  - `PTR`: `_services._dns-sd._udp.local.` → `_jts-direct._tcp.local.`
  - `PTR`: `_jts-direct._tcp.local.` → `<instanceLabel>._jts-direct._tcp.local.` (`<instanceLabel>` is sanitized 1..63 UTF-8 byte display name with `.` and control characters replaced by `-`)
  - `SRV`: `<instanceLabel>._jts-direct._tcp.local.` → priority `0`, weight `0`, port `<lanPort>` (default `49872`), target `<hostLabel>.local.` (`a-z0-9-`, fallback `jts-<first8HexDeviceId>.local.`)
  - `A`: `<hostLabel>.local.` → 4-byte private LAN IPv4 address of the interface on which the announcement/response is sent
  - `TXT`: `<instanceLabel>._jts-direct._tcp.local.` with **6 exact key-value entries**:
    1. `v=1`
    2. `id=<64-lowercase-hex companionDeviceId>`
    3. `spki=<standard Base64 DER P-256 SPKI>` (`SHA256(spkiBytes).hexLower` MUST equal `id`)
    4. `name=<1..63 UTF-8 trimmed display name>`
    5. `port=<decimal uint16 port, e.g. 49872>`
    6. `tls12=<"1" if allowWindows10TLS12 else "0">`
- **Announcements & Query Handling**:
  - Unsolicited multicast announcements on start at `0ms`, `+1000ms`, `+3000ms`, every `45s`, and on newly connected private-LAN interfaces (re-scanned every `30s`).
  - Immediate replies to `PTR`, `SRV`, `TXT`, `A`, and `ANY` (`255`) queries (supporting DNS compression pointers in multi-question `mDNSResponder` packets; unicast reply when `QU` bit is set, multicast to `224.0.0.251:5353` otherwise).

## 4. Direct Enrollment Wire Exchange (Inside `jts-direct-enroll-v1` TLS)

Each message is framed with a 4-byte big-endian `uint32` length prefix (`1..16384` bytes) followed by strict UTF-8 JSON.

### 4.1 Mac → Windows Request (`DirectEnrollmentWire.Request`)

```json
{
  "version": 1,
  "invitationId": "<lowercase uuid>",
  "proofHmacBase64": "<base64 HMAC-SHA256(secret, requestTranscript)>",
  "controllerName": "My MacBook Pro",
  "controllerDeviceId": "<64-hex sha256(controller spki)>",
  "controllerSpkiBase64": "<standard base64 DER P-256 SPKI>",
  "pairingId": "<lowercase uuid>",
  "grantId": "<lowercase uuid>",
  "fileGrantId": "<lowercase uuid>",
  "rdpGrantId": "<lowercase uuid>",
  "allowWindows10TLS12": false,
  "controllerSignatureBase64": "<base64 64-byte raw P-256 ECDSA(r||s) over requestTranscript>"
}
```

All 4 UUIDs (`pairingId`, `grantId`, `fileGrantId`, `rdpGrantId`) must be non-zero and mutually distinct.

**`requestTranscript`** (UTF-8 `\n`-joined fields, no trailing newline):
```text
jts-direct-enroll-v1
1
<invitationId>
<companionDeviceId>
<controllerDeviceId>
<controllerName>
<pairingId>
<grantId>
<fileGrantId>
<rdpGrantId>
<allowWindows10TLS12 ? "1" : "0">
```

### 4.2 Windows → Mac Response (`DirectEnrollmentWire.Response`)

All 5 keys are always emitted (using JSON `null` when absent):

```json
{
  "version": 1,
  "status": "pending",
  "boundAtUnixSeconds": null,
  "expiresAtUnixSeconds": null,
  "companionSignatureBase64": null
}
```

Allowed `status` values:
- `"pending"`: Waiting for explicit local Windows operator approval (Mac polls every 2 seconds with the same IDs).
- `"rejected"`: Rejected on Windows; Mac stops polling.
- `"expired"`: Invitation expired; Mac stops polling.
- `"bound"`: Approved and durably persisted on Windows. `boundAtUnixSeconds`, `expiresAtUnixSeconds`, and `companionSignatureBase64` (64-byte raw P-256 ECDSA `r||s`) must all be non-null.

**`ackTranscript`** (UTF-8 `\n`-joined fields, no trailing newline):
```text
jts-direct-enroll-ack-v1
1
<invitationId>
<companionDeviceId>
<controllerDeviceId>
<pairingId>
<grantId>
<fileGrantId>
<rdpGrantId>
<boundAtUnixSeconds>
<expiresAtUnixSeconds>
```

After verifying `companionSignatureBase64` against the pinned Windows SPKI, Mac saves the Windows device with `directHost`/`directPort` and immediately verifies the bound `control` lane over `jts-direct-v1`.

### 4.3 Discovery-Initiated Enrollment (`jts-direct-discovery-v1`)

When pairing a Windows Companion discovered via `_jts-direct._tcp.local.` (without a pre-minted `jtswin://pair/...` invitation), both endpoints use the exact same `JTSD` Kind `2` `DirectEnrollPreamble`, `ALPN = jts-direct-enroll-v1`, 12-key `DirectEnrollmentWire.Request`, 11-line `requestTranscript`, and 5-key `DirectEnrollmentWire.Response`:

- Mac generates a fresh non-zero lowercase UUID `invitationId`.
- Both endpoints derive the deterministic 32-byte discovery HMAC key:
  ```text
  discoveryKey = SHA256("jts-direct-discovery-v1\n<companionDeviceId>\n<lowercase-invitationId>")
  ```
- `proofHmacBase64` is `Base64(HMAC-SHA256(discoveryKey, requestTranscript))`.
- Windows enforces **at most 1 active `pending` discovery session at a time** (120-second TTL from creation): any concurrent discovery request carrying a different `invitationId` while one is already `pending` and unexpired receives `status: "rejected"` to prevent popup flooding.

### 4.4 Deterministic 6-Digit SAS Numeric Verification Code (`jts-direct-sas-v1`)

For every pending direct pairing request (both mDNS discovery and manual `jtswin://pair/...` fallback), Mac and Windows deterministically compute an identical 6-digit Short Authentication String (SAS) formatted as `"DDD DDD"` (e.g. `"482 917"`):

```text
sasInput = UTF8("jts-direct-sas-v1\n" + companionSpkiBase64 + "\n" + controllerSpkiBase64 + "\n" + requestTranscript)
digest   = SHA256(sasInput)
codeInt  = ReadUInt32BigEndian(digest[0..4]) % 1_000_000
sasCode  = sprintf("%03d %03d", codeInt / 1000, codeInt % 1000)
```

Because `sasInput` binds both endpoints' pinned P-256 SPKIs (`companionSpkiBase64` and `controllerSpkiBase64`) and the full 11-line `requestTranscript`, any active MITM substitution on the local network changes the 6-digit code displayed on Mac vs. the Windows Session-1 TopMost Desktop Approval Popup (`JTSCompanionDesktop25 --pairing-prompt`).

## 5. Reference Implementation Files in This Repository

- `Packages/JTSCompanionTransport/Sources/JTSCompanionIPC/CompanionIPCDirectEnroll.swift`
- `Packages/JTSCompanionTransport/Sources/JTSCompanionTransport/DirectEndpoint.swift`
- `Packages/JTSCompanionTransport/Sources/JTSCompanionTransport/DirectTCPByteCarrier.swift`
- `Packages/JTSCompanionTransport/Sources/JTSCompanionTransport/DirectCompanionConnector.swift`
- `Packages/JTSCompanionTransport/Sources/JTSCompanionTransport/DirectEnrollmentClient.swift`
- `Packages/JTSCompanionTransport/Sources/JTSCompanionDevices/CompanionDeviceRegistry.swift`
- `Packages/JTSCompanionTransport/Tests/JTSCompanionTransportTests/DirectTransportTests.swift`
