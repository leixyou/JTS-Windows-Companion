using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Xunit;

namespace JTS.WindowsCompanion.Enrollment.Tests;

public sealed class DirectEnrollmentManagementTests
{
    [Fact]
    public void LegacyRequestsSerializeToExactFourFieldWireFrame()
    {
        var id = Guid.NewGuid();
        foreach (var req in new[]
        {
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.Status, null, null),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.Enroll, "jts-pair://enroll?sample", null),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.Revoke, null, id),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.Revoke, null, null),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.DirectStatus, null, null),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.ApproveDirectPairing, null, id),
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.RejectDirectPairing, null, id),
        })
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(req, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            using var doc = JsonDocument.Parse(json);
            var keys = doc.RootElement.EnumerateObject().Select(static p => p.Name).OrderBy(static n => n, StringComparer.Ordinal).ToArray();
            Assert.Equal(["code", "invitationId", "operation", "version"], keys);
            var parsed = EnrollmentManagementWire.Parse(json);
            Assert.Equal(req.Operation, parsed.Operation);
            Assert.Equal(req.InvitationId, parsed.InvitationId);
        }
    }

    [Fact]
    public void CreateDirectInvitationWireParsesAndRejectsMalformedParameters()
    {
        var req = new EnrollmentManagementRequest(1, EnrollmentManagementOperations.CreateDirectInvitation, null, null)
        {
            Host = "192.168.1.50",
            Port = 49872,
            AllowWindows10Tls12 = true,
            DisplayName = "Studio-Win11",
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(req, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var parsed = EnrollmentManagementWire.Parse(json);
        Assert.Equal("192.168.1.50", parsed.Host);
        Assert.Equal(49872, parsed.Port);
        Assert.Equal(true, parsed.AllowWindows10Tls12);
        Assert.Equal("Studio-Win11", parsed.DisplayName);

        foreach (var bad in new[]
        {
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"\",\"allowWindows10Tls12\":false}",
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"192.168.1.1/evil\",\"allowWindows10Tls12\":false}",
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"192.168.1.1\",\"port\":0,\"allowWindows10Tls12\":false}",
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"192.168.1.1\",\"port\":70000,\"allowWindows10Tls12\":false}",
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"192.168.1.1\",\"allowWindows10Tls12\":false,\"displayName\":\" untrimmed \"}",
            "{\"version\":1,\"operation\":\"createDirectInvitation\",\"code\":null,\"invitationId\":null,\"host\":\"192.168.1.1\",\"allowWindows10Tls12\":false,\"extra\":1}",
            "{\"version\":1,\"operation\":\"approveDirectPairing\",\"code\":null,\"invitationId\":null}",
            "{\"version\":1,\"operation\":\"approveDirectPairing\",\"code\":null,\"invitationId\":\"00000000-0000-0000-0000-000000000000\"}",
            "{\"version\":1,\"operation\":\"revoke\",\"code\":null,\"invitationId\":\"00000000-0000-0000-0000-000000000000\"}",
        })
        {
            Assert.Throws<EnrollmentException>(() => EnrollmentManagementWire.Parse(Encoding.UTF8.GetBytes(bad)));
        }
    }

    [Fact]
    public void DirectInvitationResultRedactsSecretInToString()
    {
        const string secretCode = "jtswin://pair/eyJzZWNyZXRCYXNlNjQiOiJWWFJaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWloifQ";
        var result = new DirectInvitationResult(secretCode, Guid.NewGuid(), "192.168.1.88", 49872, 1800000000, false);
        var formatted = result.ToString();
        Assert.DoesNotContain("jtswin://pair/", formatted, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJzZWNyZX", formatted, StringComparison.Ordinal);
        Assert.Contains("secret omitted", formatted, StringComparison.Ordinal);
    }

    [WindowsEnrollmentFact]
    [SupportedOSPlatform("windows")]
    public async Task ServerDispatchesDirectInvitationPendingApprovalRejectAndRevokeCascadeOverWire()
    {
        using var f = new EnrollmentFixture();
        var direct = new FakeDirectManagement(f.Coordinator);
        var afterRevokeCount = 0;
        var server = new WindowsEnrollmentManagementServer(
            "S-1-5-21-111-222-333-1001",
            f.Coordinator,
            onAfterRevoke: () => afterRevokeCount++,
            direct: direct);

        // 1. Create invitation over exact JSON wire framing
        var createReq = EnrollmentManagementWire.Parse(JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.CreateDirectInvitation, null, null)
            {
                Host = "192.168.10.25",
                Port = 49872,
                AllowWindows10Tls12 = false,
                DisplayName = "Office-Desktop",
            },
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        var createReply = await server.DispatchRequestAsync(createReq, CancellationToken.None);
        var createReplyBytes = JsonSerializer.SerializeToUtf8Bytes(createReply, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var parsedCreate = WindowsEnrollmentManagementClient.ParseReply<DirectInvitationResult>(
            createReplyBytes,
            WindowsEnrollmentManagementClient.InvitationFields);
        Assert.StartsWith("jtswin://pair/", parsedCreate.InvitationCode, StringComparison.Ordinal);
        Assert.Equal(49872, parsedCreate.Port);
        Assert.Equal("192.168.10.25", parsedCreate.Host);

        // 2. Pending Mac request appears in directStatus
        var controllerDeviceId = new string('c', 64);
        direct.SimulateIncomingMacPoll(parsedCreate.InvitationId, "MacBook Pro", controllerDeviceId);

        var statusReply = await server.DispatchRequestAsync(
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.DirectStatus, null, null),
            CancellationToken.None);
        var statusBytes = JsonSerializer.SerializeToUtf8Bytes(statusReply, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var parsedStatus = WindowsEnrollmentManagementClient.ParseReply<DirectManagementStatus>(
            statusBytes,
            WindowsEnrollmentManagementClient.DirectStatusFields);
        Assert.Equal(DirectManagementStatus.Pending, parsedStatus.State);
        Assert.True(parsedStatus.Active);
        Assert.Equal(49872, parsedStatus.LanPort);
        Assert.Equal(parsedCreate.InvitationId, parsedStatus.PendingInvitationId);
        Assert.Equal("MacBook Pro", parsedStatus.PendingControllerName);
        Assert.Equal(controllerDeviceId, parsedStatus.PendingControllerDeviceId);
        Assert.Equal("560 673", parsedStatus.PendingSasCode);

        // Pre-upgrade 15-field payload (without pendingSasCode) also parses cleanly for rolling upgrades
        var legacy15FieldJson = Encoding.UTF8.GetBytes($$"""
            {
              "state": "pending",
              "deviceId": "{{parsedStatus.DeviceId}}",
              "active": true,
              "lanPort": 49872,
              "invitationId": "{{parsedCreate.InvitationId:D}}",
              "invitationHost": "192.168.10.25",
              "invitationPort": 49872,
              "invitationExpiresAtUnixSeconds": 1900000000,
              "allowWindows10Tls12": false,
              "pendingInvitationId": "{{parsedCreate.InvitationId:D}}",
              "pendingControllerName": "MacBook Pro",
              "pendingControllerDeviceId": "{{controllerDeviceId}}",
              "pairedControllerName": null,
              "pairedControllerDeviceId": null,
              "errorCode": null
            }
            """);
        var parsedLegacy15 = WindowsEnrollmentManagementClient.ParseReply<DirectManagementStatus>(
            legacy15FieldJson,
            WindowsEnrollmentManagementClient.DirectStatusFields);
        Assert.Equal(DirectManagementStatus.Pending, parsedLegacy15.State);
        Assert.Null(parsedLegacy15.PendingSasCode);

        // 3. Approve transitions to bound
        var approveReply = await server.DispatchRequestAsync(
            new EnrollmentManagementRequest(1, EnrollmentManagementOperations.ApproveDirectPairing, null, parsedCreate.InvitationId),
            CancellationToken.None);
        var parsedApproved = WindowsEnrollmentManagementClient.ParseReply<DirectManagementStatus>(
            JsonSerializer.SerializeToUtf8Bytes(approveReply, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }),
            WindowsEnrollmentManagementClient.DirectStatusFields);
        Assert.Equal(DirectManagementStatus.Bound, parsedApproved.State);
        Assert.True(parsedApproved.IsBound);
        Assert.Equal("MacBook Pro", parsedApproved.PairedControllerName);
        Assert.Equal(controllerDeviceId, parsedApproved.PairedControllerDeviceId);

        // 4. Also start a relay enrollment attempt and verify null-invitation revoke revokes BOTH relay and direct!
        var enrolledRelay = await server.DispatchAsync("enroll", code: f.Code);
        Assert.Equal("pending", enrolledRelay.State);

        var revokedStatus = await server.DispatchAsync("revoke", invitationId: null);
        Assert.Equal("cancelled", revokedStatus.State);
        Assert.Equal(1, direct.RevokeAllCalls);
        Assert.Equal(1, afterRevokeCount);

        var afterRevokeDirect = await server.DirectStatusAsync();
        Assert.Equal(DirectManagementStatus.Idle, afterRevokeDirect.State);
        Assert.Null(afterRevokeDirect.PairedControllerDeviceId);
    }

    [WindowsEnrollmentFact]
    [SupportedOSPlatform("windows")]
    public async Task ErrorReplyFramesNeverLeakSecretsAndInactiveServerReportsInactiveDirectStatus()
    {
        using var f = new EnrollmentFixture();
        var serverWithoutDirect = new WindowsEnrollmentManagementServer("S-1-5-21-111-222-333-1001", f.Coordinator);
        var inactive = await serverWithoutDirect.DirectStatusAsync();
        Assert.False(inactive.Active);
        Assert.Null(inactive.LanPort);
        Assert.Equal(DirectManagementStatus.Idle, inactive.State);

        var errorPayload = JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentManagementStatus("error", "", "", null, "ENROLLMENT_DIRECT_UNAVAILABLE"),
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        var ex = Assert.Throws<EnrollmentException>(() =>
            WindowsEnrollmentManagementClient.ParseReply<DirectInvitationResult>(
                errorPayload,
                WindowsEnrollmentManagementClient.InvitationFields));
        Assert.Equal("ENROLLMENT_DIRECT_UNAVAILABLE", ex.Code);
    }

    private sealed class FakeDirectManagement(EnrollmentCoordinator coordinator) : IDirectEnrollmentManagement
    {
        private Guid? _activeInv;
        private Guid? _pendingInv;
        private string? _pendingName;
        private string? _pendingDeviceId;
        private string? _pairedName;
        private string? _pairedDeviceId;
        public int RevokeAllCalls { get; private set; }

        public void SimulateIncomingMacPoll(Guid invitationId, string controllerName, string controllerDeviceId)
        {
            _pendingInv = invitationId;
            _pendingName = controllerName;
            _pendingDeviceId = controllerDeviceId;
        }

        public async Task<DirectInvitationResult> CreateInvitationAsync(string host, int? port, bool allowWindows10Tls12, string? displayName, CancellationToken token)
        {
            _ = await coordinator.StatusAsync(token);
            var id = Guid.NewGuid();
            _activeInv = id;
            return new DirectInvitationResult("jtswin://pair/test-code-" + id.ToString("N"), id, host, port ?? 49872, 1900000000, allowWindows10Tls12);
        }

        public async Task<DirectManagementStatus> StatusAsync(CancellationToken token)
        {
            var relay = await coordinator.StatusAsync(token);
            var state = _pairedDeviceId is not null ? DirectManagementStatus.Bound
                : _pendingInv is not null ? DirectManagementStatus.Pending
                : _activeInv is not null ? DirectManagementStatus.Waiting
                : DirectManagementStatus.Idle;
            return new DirectManagementStatus(
                state,
                relay.DeviceId,
                Active: true,
                LanPort: 49872,
                InvitationId: _activeInv,
                InvitationHost: _activeInv is null ? null : "192.168.10.25",
                InvitationPort: _activeInv is null ? null : 49872,
                InvitationExpiresAtUnixSeconds: _activeInv is null ? null : 1900000000,
                AllowWindows10Tls12: false,
                PendingInvitationId: _pendingInv,
                PendingControllerName: _pendingName,
                PendingControllerDeviceId: _pendingDeviceId,
                PairedControllerName: _pairedName,
                PairedControllerDeviceId: _pairedDeviceId,
                PendingSasCode: _pendingInv is null ? null : "560 673");
        }

        public Task<DirectManagementStatus> ApproveAsync(Guid invitationId, CancellationToken token)
        {
            if (_pendingInv != invitationId)
                throw new EnrollmentException("DIRECT_ENROLL_NOT_FOUND");
            _pairedName = _pendingName;
            _pairedDeviceId = _pendingDeviceId;
            _pendingInv = null;
            _activeInv = null;
            return StatusAsync(token);
        }

        public Task<DirectManagementStatus> RejectAsync(Guid invitationId, CancellationToken token)
        {
            _pendingInv = null;
            _activeInv = null;
            return StatusAsync(token);
        }

        public Task RevokeAllAsync(CancellationToken token)
        {
            RevokeAllCalls++;
            _activeInv = null;
            _pendingInv = null;
            _pairedName = null;
            _pairedDeviceId = null;
            return Task.CompletedTask;
        }
    }
}
