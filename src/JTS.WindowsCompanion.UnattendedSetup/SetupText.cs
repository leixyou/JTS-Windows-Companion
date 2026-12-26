namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class SetupText
{
    internal const string Title = "JTS Terminal — Windows connection";
    internal const string Changes = "Choose External Relay Server or LAN Direct Mode (No RDP, Port 8443). Paste the one-use connection code from your Mac. "
        + "On a new computer, setup installs the Authority service, the Desktop Broker service, and a separate standard-account script Worker. "
        + "On an installed computer, it opens the existing connection. The Mac's AI-control permission includes delegated pairing.\r\n\r\n"
        + "Traffic remains encrypted end-to-end with pinned device mutual TLS. Outer HTTPS certificate checks are skipped by default; "
        + "device identity checks remain required. Scripts use the Worker's account permissions; Companion desktop requires explicit desktop authorization.";
    internal const string OriginHelp = "External Relay: optional install before obtaining a code. Enter only the relay's HTTPS root address. "
        + "You can return to this window to paste a code later.";
    internal const string LanDirectHelp = "LAN Direct Mode (No RDP): hosts an embedded HTTPS/WSS endpoint on your local network so Mac JTS Terminal can connect without an external relay or RDP 3389. "
        + "Install first (explicit approval is required to open Windows Firewall TCP port 8443 on Private LocalSubnet), copy the HTTPS URL below into Mac JTS Terminal, then paste the one-use connection code above.";
    internal const string LanFirewallNote = "Firewall policy: inbound TCP port is never opened silently. Setup asks for your explicit approval (default: No) for rule 'JTS Companion 2.5 LAN Direct (TCP-In)' (Private profile, LocalSubnet, bound to AuthorityService.exe).";
    internal const string Ready = "Paste a connection code to install and pair, or install LAN Direct Mode below first. No Windows desktop login is required for pairing.";
    internal const string Busy = "Installing local services. Keep this window open until the installation transaction finishes.";
    internal const string Review = "An incomplete or inconsistent installation needs local review. Setup will not overwrite its services or records.";
}
