# LAN Direct Mode (`jts-direct-v1`) & Non-RDP Companion Desktop (`desktop-v1`)

`JTS-Windows-Companion` 2.5 supports **non-RDP remote desktop (`desktop-v1`)** and an optional native **LAN Direct Mode (`direct://<LAN-IP>:49872`)** implementing the `jts-direct-v1` / `jts-direct-enroll-v1` wire specification (`Protocols/JTSCompanion/direct-v1.md`) for direct pairing and streaming with Mac **`JTS-Terminal-2.0`** — zero external relay server, zero dependency on Windows Remote Desktop / TCP 3389, and compatible with Windows 10/11 Home, Pro, and Enterprise x64.

By default, unattended installations preserve a **zero-inbound-listener** posture (`lanDirect: null` / disabled) and connect strictly outbound to an external `JTS-Relay`. LAN Direct Mode is enabled only when an interactive administrator explicitly selects it in `UnattendedSetup` or passes `--lan-direct --authorize-firewall` on an elevated CLI.

---

## 1. Three-Service Cross-Session Architecture

Unattended 2.5 installs three isolated Windows services:

| Service | Account | Start Type | Responsibility |
| --- | --- | --- | --- |
| `JTSCompanionAuthority25` | Dedicated standard account (`JTS25A_<id>`) | Automatic | Owns device P-256 identity, `pairings.sqlite`, `control-grants.sqlite`, `desktop-grants.sqlite`, `jobs.sqlite`, outbound relay client and/or native `DirectLanServer` (`49872`), and pinned mutual TLS. |
| `JTSCompanionWorker25` | Dedicated standard account (`JTS25W_<id>`) | Demand | Executes `control-v1` background commands under a separate non-admin local account. |
| `JTSCompanionDesktop25` | `LocalSystem` (`S-1-5-18`) | Automatic | Listens on protected pipe `\\.\pipe\JTSCompanionDesktopBroker25` (DACL restricted to `SYSTEM` + `AuthoritySid`, verified against live SCM `JTSCompanionAuthority25` PID and signed release manifest) and supervises per-session children inside `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Objects. |

For an active `desktop-v1` session, `JTSCompanionDesktop25` supervises two role-separated child processes in the target interactive Windows session:

1. **`--session-host` (`SYSTEM` in Session `N`)**: tracks `Default`, `Winlogon` (lock/sign-in screen), and `Secure` (UAC prompt) desktops; captures monitors via DXGI Desktop Duplication with seamless GDI `BitBlt` + cursor compositing fallback; encodes low-latency Annex-B H.264 (`MediaFoundationH264Encoder`, 500 kbps–4 Mbps, 5–30 fps) for live viewport streaming and independent WIC JPEG snapshots for `observe`; and enforces single-use 10-second `observationID` consumption + `HeldInputJournal` auto-release on disconnect/revocation.
2. **`--user-agent` (`WTSQueryUserToken` real logged-in user in Session `N`, strictly rejecting `S-1-5-18`)**: serves `bindUserSession` -> `user.uia`, `user.command`, and `user.files` inside `%ProgramData%\JTS Terminal\Companion25\shared` (provisioned with `(A;OICI;0x1301bf;;;IU)` so the interactive user can read/write within `shared`). If no user is logged into the selected Windows session (`ERROR_NO_TOKEN`), `bindUserSession` fails closed with `DESKTOP_USER_SESSION_UNAVAILABLE` without ever falling back to `SYSTEM`.

---

## 2. Native `jts-direct-v1` / `jtswin://pair/...` Security & Wire Model

When LAN Direct Mode is enabled, `JTSCompanionAuthority25` hosts `DirectLanServer` + `DirectEnrollmentCoordinator` on raw TCP port **`49872`** (`direct://<LAN-IP>:49872`) without running any self-polling HTTPS/WebSocket relay loop when `relayOrigin` points to the local LAN placeholder.

### Layer 1: Private Subnet Gate & `JTSD` Preamble (`LanSubnetPolicy` + `DirectPreamble`)
- Connections from non-private source IPs are rejected before reading any preamble or starting TLS unless explicitly configured otherwise. Allowed ranges are loopback (`127.0.0.0/8`, `::1`), RFC 1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 3927 link-local (`169.254.0.0/16`), RFC 4193 IPv6 ULA (`fc00::/7`), and IPv6 link-local (`fe80::/10`), with IPv4-mapped IPv6 addresses normalized and per-IP concurrency/rate limits enforced.
- Every connection begins with the 8-byte `JTSD` header (`0x4A 0x54 0x53 0x44`, version `0x01`, kind `1` = Lane or kind `2` = Enroll, reserved `0x00`, big-endian `uint16` strict JSON length `1..1024`).

### Layer 2: Windows-Minted `jtswin://pair/...` Code & Local Operator Approval (`ALPN: jts-direct-enroll-v1`)
- The elevated Windows Setup UI requests a 5-minute invitation over the administrator/authority-only named pipe `\\.\pipe\JTSCompanionEnrollment25` (`createDirectInvitation`), producing **`jtswin://pair/<unpadded-base64url>`** with 10 alphabetically sorted JSON keys (including Windows `companionDeviceId`, `companionSpkiBase64`, 256-bit `secretBase64`, `host`, `port: 49872`, `expiresAtUnixSeconds`, and `allowWindows10TLS12`). Secrets are redacted from `ToString()`, logs, and error responses.
- When the user pastes `jtswin://pair/...` into Mac **`JTS Terminal 2`**, Mac opens a Kind 2 (`Enroll`) connection over TLS (`ALPN: jts-direct-enroll-v1`, pinning Windows SPKI from the invitation), proves possession of both the 256-bit invitation secret (`HMAC-SHA256`) and its P-256 controller key (64-byte IEEE P1363 signature over the 11-line `jts-direct-enroll-v1` transcript), and locks the pairing parameters while receiving `status: "pending"`.
- Windows Setup displays an incoming approval banner showing the Mac's `controllerName` and `controllerDeviceId` fingerprint. Only when the local Windows administrator clicks **Approve** (`approveDirectPairing`) does Windows durably commit `ControlGrant` + `RelayDevicePairing`, activate the peer epoch, and return `status: "bound"` with a companion-signed 11-line `jts-direct-enroll-ack-v1` receipt on Mac's next 2-second poll.

### Layer 3: Domain-Separated Pinned mTLS Lanes (`ALPN: jts-direct-v1`) & `"direct://local"` Desktop Grant
- Every Kind 1 (`control`, `file`, `rdp`, `desktop`) connection negotiates mutual TLS with `ALPN = jts-direct-v1` (strictly isolated from `jts-direct-enroll-v1` and `jts-relay-v1`), verifies pinned device SPKIs, and exchanges an encrypted `RelayBinding` frame.
- `desktop.authorize` (`jts-desktop-grant-v1`) accepts `relayOrigin: "direct://local"` when LAN Direct is enabled, committing the sidecar grant to `desktop-grants.sqlite` and returning a signed `jts-desktop-grant-ack-v1` receipt.
- Clicking **Revoke Pairing** on Windows executes the full local revocation cascade (`desktop-grants.sqlite` -> `JTSCompanionDesktop25` broker drain -> `control-grants.sqlite` -> `pairings.sqlite` -> immediate TCP/TLS socket cut + active invitation cancellation).

---

## 3. Port 49872 Firewall Authorization & Seamless `:8443` Upgrade

Inbound firewall access is **never** opened silently:

- **Exact Rule Specification (`WindowsLanFirewallManager`)**:
  - **Rule Name**: `JTS Companion 2.5 LAN Direct (TCP-In)`
  - **Direction / Action**: Inbound Allow (`TCP`, Local Port `49872` by default, or configured port `1024..65535`)
  - **Profile**: `Private` only (`Public` and `Domain` profiles remain blocked)
  - **Remote Addresses**: `LocalSubnet` only
  - **Program Path**: exact installed `%ProgramFiles%\JTS Terminal\Companion25\<enrollment-id>\JTS.WindowsCompanion.AuthorityService.exe`
- **Mandatory Default-No Prompt**: clicking **Install / Upgrade & Authorize Port 49872** presents an explicit confirmation dialog listing all rule attributes with **No** selected by default (`MessageBoxResult.No`). Declining aborts before modifying services or Windows Firewall.
- **CLI Mandatory `--authorize-firewall` Gate**: any CLI invocation with `--lan-direct` that omits `--authorize-firewall` fails closed immediately with stderr `LAN_FIREWALL_AUTHORIZATION_REQUIRED`.
- **In-Place Upgrade from Legacy `:8443` Builds (`WindowsUnattendedInstaller.UpgradeInstalledAsync`)**: if a PC already has an earlier `:8443` installation, Setup displays an amber upgrade notice and upgrades in-place in one click — stopping services, atomically updating the signed binaries in `ProgramDirectory`, registering/updating `JTSCompanionDesktop25`, atomically updating `authority.json` to `schemaVersion: 2` on port `49872` (preserving `enrollmentId`, `deviceId`, dedicated accounts, `identity.sealed`, and SQLite stores), updating the firewall rule to TCP `49872` after explicit **Yes** approval, and immediately minting a fresh `jtswin://pair/...` code.

---

## 4. Setup Walkthrough with `JTS-Terminal-2.0`

### Option A: Interactive Windows 11 Fluent GUI (Recommended)
1. Ensure both the Mac and the Windows PC are on the same private local network, and Windows marks the network profile as **Private** (`Settings -> Network & internet -> Properties -> Private network`).
2. Run `JTS-Windows-Companion-2.5-*.exe` on Windows and approve the UAC elevation prompt.
3. Select **`⚡ LAN Direct (No RDP, Port 49872)`** (`⚡ 局域网无 RDP 直连 (端口 49872)`). Verify the detected LAN IPv4 (`direct://<LAN-IP>:49872`); check **Windows 10 / Server 2019 Compatibility (Allow TLS 1.2)** only if running on Windows 10 / Server 2019 without TLS 1.3 cipher support.
4. Click **Install Direct Service & Authorize Port 49872** (or **Upgrade / Apply Direct Config & Authorize Port 49872** on an existing `:8443` machine), review the firewall rule details, and click **Yes**.
5. Card 2 automatically generates a 5-minute **`jtswin://pair/...`** code. Click **Copy Pairing Code to Mac** (`📋 复制配对码到 Mac`).
6. In **`JTS Terminal 2`** on your Mac, paste the `jtswin://pair/...` code to start direct pairing.
7. Within a couple of seconds, Card 2 on Windows highlights the incoming Mac request (`🔔 Incoming Mac Direct Pairing Request: <Mac Name>` + controller device fingerprint). Click **`✓ Approve & Bind This Mac`** (`✓ 批准并绑定此 Mac`).
8. Mac automatically transitions to **Bound** and connects directly over `jts-direct-v1` (`control`, `file`, and non-RDP `Companion desktop`).

### Option B: Elevated Administrator CLI

```powershell
# Install (or upgrade) 3 services in LAN Direct mode and authorize Private LocalSubnet TCP 49872:
.\JTS-Windows-Companion-2.5-DEVELOPMENT-NOT-FOR-DISTRIBUTION-win-x64.exe `
  --lan-direct --port 49872 --authorize-firewall
```

For External Relay mode (`☁ External Relay Server`), select the External Relay tab in Setup (or pass `--relay https://relay.example.com:8443`), paste the `jts-pair://enroll?...` code generated by Mac against that relay, and click **Connect & Bind Mac**.
