namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class SetupText
{
    internal const string Title = "JTS Windows Companion";
    internal const string Changes = "Choose LAN Direct (No RDP, Port 49872) or External Relay Server. "
        + "In LAN Direct mode, setup hosts an embedded mutual-TLS endpoint on port 49872, mints a one-use jtswin://pair/... pairing code to copy into Mac JTS Terminal 2, and asks you to approve the incoming Mac connection here. "
        + "On a new computer, setup installs the Authority service, the Desktop Broker service, and a separate standard-account script Worker.\r\n\r\n"
        + "Traffic remains encrypted end-to-end with pinned device mutual TLS. Scripts use the Worker's account permissions; Companion desktop requires explicit desktop authorization.";
    internal const string OriginHelp = "External Relay: optional install before obtaining a code. Enter only the relay's HTTPS root address. "
        + "You can return to this window to paste a code later.";
    internal const string LanDirectHelp = "LAN Direct Mode (No RDP): hosts a native jts-direct-v1 mutual-TLS endpoint on your local network so Mac JTS Terminal 2 can connect without an external relay or RDP 3389. "
        + "Install first (explicit approval is required to open Windows Firewall TCP port 49872 on Private LocalSubnet), copy the generated jtswin://pair/... pairing code into Mac JTS Terminal 2, then click Approve here.";
    internal const string LanFirewallNote = "Firewall policy: inbound TCP port is never opened silently. Setup asks for your explicit approval (default: No) for rule 'JTS Companion 2.5 LAN Direct (TCP-In)' (Private profile, LocalSubnet, bound to AuthorityService.exe).";
    internal const string Ready = "Install LAN Direct Mode on port 49872 to generate a Windows pairing code, or switch to External Relay mode to paste a relay code.";
    internal const string Busy = "Installing local services. Keep this window open until the installation transaction finishes.";
    internal const string Review = "An incomplete or inconsistent installation needs local review. Setup will not overwrite its services or records.";
}
