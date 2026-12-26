# LAN Direct Mode & Non-RDP Companion Desktop (`desktop-v1`)

`JTS-Windows-Companion` 2.5 supports **non-RDP remote desktop (`desktop-v1`)** and an optional **LAN Direct Mode (`https://<LAN-IP>:8443`)** that works out-of-the-box with Mac **`JTS-Terminal-2.0`** (zero Mac client code changes, zero dependency on Windows Remote Desktop / TCP 3389, and compatible with Windows 10/11 Home, Pro, and Enterprise x64).

By default, unattended installations preserve a **zero-inbound-listener** posture (`lanDirect: null` / disabled) and connect strictly outbound to an external `JTS-Relay`. LAN Direct Mode is enabled only when an interactive administrator explicitly selects it in `UnattendedSetup` or passes `--lan-direct --authorize-firewall` on an elevated CLI.

---

## 1. Three-Service Cross-Session Architecture

Unattended 2.5 installs three isolated Windows services:

| Service | Account | Start Type | Responsibility |
| --- | --- | --- | --- |
| `JTSCompanionAuthority25` | Dedicated standard account (`JTS25A_<id>`) | Automatic | Owns device P-256 identity, `pairings.sqlite`, `control-grants.sqlite`, `desktop-grants.sqlite`, `jobs.sqlite`, outbound or embedded LAN relay transport, and inner pinned mTLS. |
| `JTSCompanionWorker25` | Dedicated standard account (`JTS25W_<id>`) | Demand | Executes `control-v1` background commands under a separate non-admin local account. |
| `JTSCompanionDesktop25` | `LocalSystem` (`S-1-5-18`) | Automatic | Listens on protected pipe `\\.\pipe\JTSCompanionDesktopBroker25` (DACL restricted to `SYSTEM` + `AuthoritySid`, verified against live SCM `JTSCompanionAuthority25` PID and signed release manifest) and supervises per-session children inside `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Objects. |

For an active `desktop-v1` session, `JTSCompanionDesktop25` supervises two role-separated child processes in the target interactive Windows session:

1. **`--session-host` (`SYSTEM` in Session `N`)**: tracks `Default`, `Winlogon` (lock/sign-in screen), and `Secure` (UAC prompt) desktops; captures monitors via DXGI Desktop Duplication with seamless GDI `BitBlt` + cursor compositing fallback; encodes low-latency Annex-B H.264 (`MediaFoundationH264Encoder`, 500 kbps–4 Mbps, 5–30 fps) for live viewport streaming and independent WIC JPEG snapshots for `observe`; and enforces single-use 10-second `observationID` consumption + `HeldInputJournal` auto-release on disconnect/revocation.
2. **`--user-agent` (`WTSQueryUserToken` real logged-in user in Session `N`, strictly rejecting `S-1-5-18`)**: serves `bindUserSession` -> `user.uia`, `user.command`, and `user.files` inside `%ProgramData%\JTS Terminal\Companion25\shared` (provisioned with `(A;OICI;0x1301bf;;;IU)` so the interactive user can read/write within `shared`). If no user is logged into the selected Windows session (`ERROR_NO_TOKEN`), `bindUserSession` fails closed with `DESKTOP_USER_SESSION_UNAVAILABLE` without ever falling back to `SYSTEM`.

---

## 2. Three-Layer LAN Direct Authentication Model

When LAN Direct Mode is enabled, `JTSCompanionAuthority25` hosts `EmbeddedLanRelayServer` on `https://<LAN-IP>:8443` using a DPAPI-sealed, auto-rotating self-signed P-256 TLS outer certificate (`lan-outer-tls.sealed`). Because `JTS-Terminal-2.0` skips outer carrier PKI chain validation by default while requiring inner pinned mutual TLS, three independent layers protect the LAN listener against local network scanning and ARP/DNS MITM attacks:

### Layer 1: Private Subnet Gate & Controller Admission (`LanSubnetPolicy` + `LanControllerAdmissionStore`)
- Connections from non-private source IPs are rejected before TLS/HTTP processing unless explicitly configured otherwise. Allowed ranges are loopback (`127.0.0.0/8`, `::1`), RFC 1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 3927 link-local (`169.254.0.0/16`), RFC 4193 IPv6 ULA (`fc00::/7`), and IPv6 link-local (`fe80::/10`), with IPv4-mapped and IPv4-compatible IPv6 addresses normalized to prevent dual-stack filter bypasses.
- Per-IP concurrency and request rate limits bound unauthenticated traffic.
- `POST /v1/challenges` issues 60-second single-use HMAC challenges **only** to admitted `controllerDeviceId` identities stored in `lan-admissions.sealed` (or, for `operation: "enrollment"` only, during an active 15-minute Admin-Authorized Pairing Window while the machine is unpaired or an elevated local administrator has the connection manager open). Unrecognized LAN scanners receive HTTP `403`.

### Layer 2: Out-of-Band 256-Bit `jts-pair://enroll` Secret
- During one-code LAN pairing, the Mac posts an AES-256-GCM encrypted enrollment offer to `EmbeddedLanRelayServer`. While the controller is not yet admitted, its invitation is quarantined alongside its raw `JTS-RELAY-AUTH-V2` transcript and 64-byte P-256 signature.
- When the administrator pastes the `jts-pair://enroll` URI into Windows Setup (never transmitted in cleartext over the network), Windows derives the HKDF-SHA256 keys, decrypts the offer, verifies `SHA256(controllerSPKI) == controllerDeviceId` and verifies the quarantined `JTS-RELAY-AUTH-V2` signature before promoting the controller into `lan-admissions.sealed`, signing `JTS-PAIR-1`, and requiring the Mac's `JTS-PAIR-CONFIRM-2` confirmation signature. An active LAN MITM without the 256-bit code cannot decrypt, forge, or alter either endpoint identity.

### Layer 3: Inner End-to-End Pinned Mutual TLS & `desktop-v1` Sidecar Grant
- Every `control`, `file`, `rdp`, and `desktop` WebSocket channel runs an inner mutual-TLS `SslStream` (`ALPN: jts-relay-v1`) with strict SHA-256 SPKI pinning and session/lane binding verification.
- Opening a `desktop` lane additionally requires a valid `jts-desktop-grant-v1` P-256 signed sidecar proof committed via `desktop.authorize` (`desktop-grants.sqlite`, signed back with `jts-desktop-grant-ack-v1`) and live 2-second re-verification against both the parent pairing epoch and `Status` control grant. Revoking the parent pairing tombstones `desktop-grants.sqlite`, terminates active desktop streams, releases held keys/buttons, and drains `--user-agent` before issuing `JTS-PAIR-REVOKED-2`.

---

## 3. Port 8443 Firewall Authorization Contract

Inbound firewall access is **never** opened silently:

- **Exact Rule Specification (`WindowsLanFirewallManager`)**:
  - **Rule Name**: `JTS Companion 2.5 LAN Direct (TCP-In)`
  - **Direction / Action**: Inbound Allow (`TCP`, Local Port `8443` or configured port `1024..65535`)
  - **Profile**: `Private` only (`Public` and `Domain` profiles remain blocked)
  - **Remote Addresses**: `LocalSubnet` only
  - **Program Path**: exact installed `%ProgramFiles%\JTS Terminal\Companion25\<enrollment-id>\JTS.WindowsCompanion.AuthorityService.exe`
- **GUI Mandatory Default-No Prompt**: clicking **Install & Authorize LAN Direct** (or **Connect** in LAN Direct Mode) presents an explicit warning dialog listing all rule attributes above with **No** selected by default (`MessageBoxDefaultButton.Button2`). Declining aborts before starting any installation transaction or modifying Windows Firewall. Only after explicit **Yes** approval and `ProgramDirectory` commit does Setup construct `LanFirewallAuthorization` (15-minute max consent age, elevated admin check) and invoke `WindowsLanFirewallManager.AuthorizeAndOpenPort(...)`.
- **CLI Mandatory `--authorize-firewall` Gate**: any CLI invocation with `--lan-direct` that omits `--authorize-firewall` fails closed immediately with exit code `2` and stderr `LAN_FIREWALL_AUTHORIZATION_REQUIRED`.

---

## 4. Setup Walkthrough with `JTS-Terminal-2.0`

### Option A: Interactive GUI (One-Code LAN Pairing — Recommended)
1. Ensure both the Mac and the Windows PC are on the same private local network, and Windows marks the network profile as **Private** (`Settings -> Network & internet -> Properties -> Private network`).
2. Run the native Windows setup executable (`JTS-Windows-Companion-2.5-*.exe`) and approve the Windows UAC prompt.
3. Select **LAN Direct Mode (No RDP, Port 8443)**. Setup auto-detects your active private LAN IPv4 address and displays `https://<LAN-IP>:8443` (leave the optional Mac Controller SPKI box blank for one-code pairing, or paste a canonical Base64 P-256 SPKI to pre-admit a specific Mac).
4. Click **Install & Authorize LAN Direct**, review the exact firewall rule details in the confirmation dialog, and click **Yes**. Wait for local services to start, then click **Copy URL** (keep the Windows Connection Manager window open so the 15-minute pairing window stays active).
5. In **`JTS-Terminal-2.0`** on your Mac:
   - Add a Relay Station using the copied `https://<LAN-IP>:8443` URL.
   - Generate a one-use connection code (`jts-pair://enroll?...`) for this Windows machine.
6. Paste the `jts-pair://enroll` code into the **One-use connection code** field on Windows and click **Connect**.
7. Once `JTS-Terminal-2.0` shows the Windows machine as bound, switch the device's desktop route in `JTS-Terminal-2.0` to **`Companion desktop`**. Live H.264 desktop streaming, lock-screen/UAC viewing, `observe` AI snapshots, and interactive-user UIA/commands/files are now ready without enabling Windows RDP.

### Option B: Elevated Administrator CLI

Standalone LAN Direct installation followed by stdin code enrollment:

```powershell
# 1. Install 3 services in LAN Direct mode and authorize Private LocalSubnet TCP 8443:
.\JTS-Windows-Companion-2.5-DEVELOPMENT-NOT-FOR-DISTRIBUTION-win-x64.exe `
  --lan-direct --port 8443 --authorize-firewall

# 2. Generate a jts-pair://enroll code against https://<LAN-IP>:8443 on Mac, then pipe via stdin:
$code | .\JTS-Windows-Companion-2.5-DEVELOPMENT-NOT-FOR-DISTRIBUTION-win-x64.exe --enroll-code
```

Owner-delegated file enrollment in LAN Direct Mode:

```powershell
.\JTS-Windows-Companion-2.5-DEVELOPMENT-NOT-FOR-DISTRIBUTION-win-x64.exe `
  --lan-direct `
  --port 8443 `
  --authorize-firewall `
  --relay https://192.168.1.50:8443 `
  --delegated-enrollment C:\JTS\request.json `
  --sha256 REQUEST_SHA256_LOWERCASE `
  --export C:\JTS\windows-enrollment.json
```
