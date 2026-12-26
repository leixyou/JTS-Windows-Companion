namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed record SetupFailure(string Text, bool MayRetry = false)
{
    // Equality against complete fixed codes is intentional. Never display an arbitrary exception.Message or InnerException.
    internal static SetupFailure From(Exception error) => error.Message switch
    {
        "INSTALL_LOCAL_CONSENT_DECLINED" when error is OperationCanceledException =>
            new("Installation or firewall authorization was declined. No uncommitted firewall rule or service change was applied.", MayRetry: true),
        "LAN_FIREWALL_AUTHORIZATION_REQUIRED" =>
            new("Explicit user authorization is required before opening the LAN Direct port in Windows Firewall.", MayRetry: true),
        "LAN_FIREWALL_PORT_INVALID" =>
            new("The LAN Direct TCP port is invalid. Enter a port number between 1024 and 65535 (default: 8443).", MayRetry: true),
        "LAN_FIREWALL_PORT_MISMATCH" or "LAN_ORIGIN_MISMATCH" =>
            new("The connection code's HTTPS port or origin does not match the selected LAN Direct configuration. Generate a code on your Mac using the displayed LAN Direct URL.", MayRetry: true),
        "LAN_CONTROLLER_SPKI_INVALID" =>
            new("The Mac Controller Public Key (SPKI Base64) is invalid. Enter a canonical Base64 P-256 DER SPKI or leave the field blank for one-code LAN pairing.", MayRetry: true),
        "LAN_CONTROLLER_CAPACITY_EXCEEDED" =>
            new("At most 32 pre-admitted controller public keys can be specified during setup.", MayRetry: true),
        "LAN_FIREWALL_ELEVATION_REQUIRED" =>
            new("Opening the LAN Direct firewall rule requires an elevated Windows administrator session."),
        "LAN_FIREWALL_APPLY_FAILED" =>
            new("Services were installed, but Windows Defender Firewall rejected the inbound LAN Direct rule. Review Windows Firewall locally for rule 'JTS Companion 2.5 LAN Direct (TCP-In)'."),
        "INSTALL_RELAY_ORIGIN_REJECTED" =>
            new("The relay address was rejected. Use an HTTPS root address without credentials, a path, query or fragment.", MayRetry: true),
        "INSTALL_INTERACTIVE_ELEVATED_ADMIN_REQUIRED" or "INSTALL_ELEVATION_REQUIRED" =>
            new("Setup requires a signed-in administrator and an approved Windows elevation prompt. No automatic retry will occur."),
        "UNATTENDED_INSTALL_WINDOWS_REQUIRED" =>
            new("This setup requires a supported 64-bit Windows installation."),
        "INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW" or "INSTALL_ALREADY_ATTEMPTED" =>
            new("An existing installation or unresolved attempt needs local review. Setup will not overwrite, adopt or automatically repair it."),
        "INSTALL_ACCOUNT_OWNERSHIP_UNCERTAIN" =>
            new("Account ownership could not be confirmed. Setup preserved the installation record. Local review is required before another attempt."),
        "INSTALL_PROVISIONING_REQUIRES_LOCAL_REPAIR" =>
            new("The initialization process or its profile could not be confirmed closed. Accounts and state were preserved. Local review is required."),
        "INSTALL_ACTIVATION_REQUIRES_LOCAL_REPAIR" =>
            new("Service activation was attempted but installation completion could not be confirmed. Services may be running. State was preserved; local review is required."),
        "INSTALL_ROLLBACK_REQUIRES_LOCAL_REPAIR" =>
            new("Cleanup could not be fully confirmed. Setup preserved the installation record. Local review is required before another attempt."),
        "INSTALL_FAILED_ROLLED_BACK" =>
            new("Installation failed before activation. This attempt's confirmed-owned accounts and service registrations were removed; diagnostic state was retained. Local review is required before trying again."),
        "INSTALL_PAYLOAD_REJECTED" =>
            new("The installation payload was rejected. Use the complete, unmodified release bundle. No automatic retry will occur."),
        _ => new("Installation could not be completed safely. Do not delete installation records or retry blindly: local review is required. No automatic repair was attempted.")
    };
}
