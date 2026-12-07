using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Jellyfin.Plugin.KeycloakSync.Api;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Devices;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

/// <summary>
/// End-to-end tests of POST /KeycloakSync/Webhook: the order of checks (signature and freshness, body
/// against headers and realm, duplicates, admission) and that a 503 never consumes the delivery id.
/// </summary>
[Collection("PluginConfig")]
public sealed class WebhookControllerTests : IDisposable
{
    private const string Secret = "test-secret";
    private const long Now = 1700000000;

    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(Now));
    private readonly WebhookSignatureVerifier _verifier;
    private readonly AuditLogStore _audit;
    private readonly InboundSyncService _inbound;
    private readonly SecretStore _secrets;
    private readonly SyncStateStore _state;

    public WebhookControllerTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        Configure(webhooks: true);
        _verifier = new WebhookSignatureVerifier(_time);
        _audit = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);
        _secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_WEBHOOK_SECRET" ? Secret : null);
        _state = new SyncStateStore(_paths.Paths, NullLogger<SyncStateStore>.Instance);
        _inbound = BuildInbound();
    }

    private void Configure(bool webhooks) => _pluginFixture.Configure(c =>
    {
        c.KeycloakPublicUrl = "https://auth.example.com";
        c.Realm = "media";
        c.EnableWebhooks = webhooks;
    });

    private InboundSyncService BuildInbound()
    {
        // The controller only queues work; nothing below is called by these tests.
        var factory = new SingleClientFactory(new StubHttpMessageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable)));
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, _secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
        var seerr = new SeerrSyncClient(factory, _secrets, NullLogger<SeerrSyncClient>.Instance);
        var links = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        var state = _state;
        var suppression = new SyncSuppressionRegistry(_time);
        var users = new Mock<IUserManager>();
        var mutations = new UserMutationService(
            users.Object,
            new Mock<ISessionManager>().Object,
            new Mock<IDeviceManager>().Object,
            links,
            new PerUserLockRegistry(),
            suppression,
            _audit,
            seerr,
            state,
            _paths.Paths,
            NullLogger<UserMutationService>.Instance);
        return new InboundSyncService(users.Object, router, evaluator, discovery, mutations, seerr, links, state, suppression, _audit, _time, NullLogger<InboundSyncService>.Instance);
    }

    private static string Body(string deliveryId = "d-1", string eventType = "USER_UPDATED", string realm = "media", string? userId = "sub-1")
    {
        var body = new JsonObject
        {
            ["deliveryId"] = deliveryId,
            ["source"] = "keycloak-media-bridge",
            ["version"] = "1",
            ["kind"] = "admin",
            ["eventType"] = eventType,
            ["requiresFullReconcile"] = false,
            ["realmId"] = "realm-uuid",
            ["realm"] = realm,
            ["occurredAt"] = Now * 1000
        };
        if (userId is not null)
        {
            body["userId"] = userId;
        }

        return body.ToJsonString();
    }

    private sealed record Delivery(string Body, string DeliveryId, string EventType, string? Signature = null, long? Timestamp = null);

    private (KeycloakWebhookController Controller, BackgroundWorkQueue Queue) Controller(int capacity = 16)
    {
        var queue = new BackgroundWorkQueue(NullLogger<BackgroundWorkQueue>.Instance, capacity);
        return (new KeycloakWebhookController(_verifier, _secrets, _inbound, queue, _state, _audit, NullLogger<KeycloakWebhookController>.Instance), queue);
    }

    private static async Task<int?> SendAsync(KeycloakWebhookController controller, Delivery delivery)
    {
        var bytes = Encoding.UTF8.GetBytes(delivery.Body);
        var ts = (delivery.Timestamp ?? Now).ToString(CultureInfo.InvariantCulture);
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.Request.Headers[WebhookSignatureVerifier.TimestampHeader] = ts;
        context.Request.Headers[WebhookSignatureVerifier.DeliveryHeader] = delivery.DeliveryId;
        context.Request.Headers[WebhookSignatureVerifier.EventTypeHeader] = delivery.EventType;
        context.Request.Headers[WebhookSignatureVerifier.SignatureHeader] = delivery.Signature ?? WebhookSignatureVerifier.ComputeSignature(Secret, ts, bytes);
        controller.ControllerContext = new ControllerContext { HttpContext = context };

        var result = await controller.Receive(CancellationToken.None);
        return Assert.IsAssignableFrom<IStatusCodeActionResult>(result).StatusCode;
    }

    private static Delivery Valid(string id = "d-1", string eventType = "USER_UPDATED") => new(Body(id, eventType), id, eventType);

    [Fact]
    public async Task ValidDelivery_Is204_AndQueued_ThenADuplicateIs204WithoutWork()
    {
        var (controller, queue) = Controller(capacity: 1);

        Assert.Equal(204, await SendAsync(controller, Valid()));

        // The only slot is taken: had the duplicate been queued, it would have been a 503.
        Assert.Equal(204, await SendAsync(controller, Valid()));
        Assert.False(queue.TryEnqueue("probe", _ => Task.CompletedTask));
    }

    [Fact]
    public async Task FullQueue_Is503_AndDoesNotConsumeTheDeliveryId()
    {
        var (controller, _) = Controller(capacity: 1);
        Assert.Equal(204, await SendAsync(controller, Valid("d-1")));

        Assert.Equal(503, await SendAsync(controller, Valid("d-2")));

        // The sender's retry of d-2 must be accepted once there is room: the id was released.
        var (roomy, _) = Controller(capacity: 4);
        Assert.Equal(204, await SendAsync(roomy, Valid("d-2")));
    }

    [Fact]
    public async Task BadSignature_Is401_AndDoesNotReserveTheId()
    {
        var (controller, _) = Controller();
        var tampered = Valid() with { Signature = "sha256=" + new string('0', 64) };
        Assert.Equal(401, await SendAsync(controller, tampered));

        var bareHex = WebhookSignatureVerifier.ComputeSignature(Secret, Now.ToString(CultureInfo.InvariantCulture), Encoding.UTF8.GetBytes(Body()))["sha256=".Length..];
        Assert.Equal(401, await SendAsync(controller, Valid() with { Signature = bareHex }));

        Assert.Equal(DeliveryReservation.Reserved, _verifier.TryReserveDelivery("d-1"));
    }

    [Fact]
    public async Task StaleTimestamp_Is401()
    {
        var (controller, _) = Controller();
        Assert.Equal(401, await SendAsync(controller, Valid() with { Timestamp = Now - 61 }));
        Assert.Equal(401, await SendAsync(controller, Valid() with { Timestamp = Now + 61 }));
        Assert.Equal(204, await SendAsync(controller, Valid() with { Timestamp = Now - 60 }));
    }

    [Fact]
    public async Task SignedBodyThatDisagreesWithItsHeaders_Is400_AndDoesNotReserveTheId()
    {
        var (controller, _) = Controller();

        // Delivery id in the body differs from the header.
        Assert.Equal(400, await SendAsync(controller, new Delivery(Body("d-OTHER"), "d-1", "USER_UPDATED")));

        // Event type in the body differs from the header.
        Assert.Equal(400, await SendAsync(controller, new Delivery(Body("d-1", "USER_DELETED"), "d-1", "USER_UPDATED")));

        // Another realm.
        Assert.Equal(400, await SendAsync(controller, new Delivery(Body(realm: "other"), "d-1", "USER_UPDATED")));

        // Missing required fields: the Java test vector body is correctly signed but incomplete.
        var java = new Delivery(WebhookSignatureVerifierTests.JavaBody, "d-1", "USER_DELETED");
        Assert.Equal(400, await SendAsync(controller, java));

        // Not JSON at all.
        Assert.Equal(400, await SendAsync(controller, new Delivery("not json", "d-1", "USER_UPDATED")));

        // USER_DELETED needs a userId.
        Assert.Equal(400, await SendAsync(controller, new Delivery(Body("d-1", "USER_DELETED", userId: null), "d-1", "USER_DELETED")));

        Assert.Equal(DeliveryReservation.Reserved, _verifier.TryReserveDelivery("d-1"));
    }

    [Fact]
    public async Task UnsignedJunk_Is401_BeforeTheBodyIsEvenParsed()
    {
        var (controller, _) = Controller();
        Assert.Equal(401, await SendAsync(controller, new Delivery("not json", "d-1", "USER_UPDATED", Signature: "sha256=" + new string('a', 64))));
    }

    [Fact]
    public async Task WebhooksOff_Is404()
    {
        Configure(webhooks: false);
        var (controller, _) = Controller();
        Assert.Equal(404, await SendAsync(controller, Valid()));
    }

    [Fact]
    public async Task OversizedBody_Is413()
    {
        var (controller, _) = Controller();
        var huge = new string('x', KeycloakWebhookController.MaxBodyBytes + 1);
        Assert.Equal(413, await SendAsync(controller, new Delivery(huge, "d-1", "USER_UPDATED")));
    }

    [Fact]
    public async Task ConcurrentDuplicate_IsNeverAcknowledged_WhileTheFirstCopyIsStillBeingAdmitted()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();

        // Copy 1 is inside admission (e.g. the queue write) and will be rejected (queue full).
        var first = Task.Run(() => _verifier.TryAdmitDelivery("dup-1", () =>
        {
            entered.Set();
            release.Wait(TimeSpan.FromSeconds(10));
            return false;
        }));
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)));

        // Copy 2 arrives meanwhile: it must neither be treated as a duplicate nor return early.
        var secondAdmitted = false;
        var second = Task.Run(() => _verifier.TryAdmitDelivery("dup-1", () => secondAdmitted = true));
        await Task.Delay(150);
        Assert.False(second.IsCompleted);

        release.Set();
        Assert.Equal(DeliveryAdmission.Rejected, await first);
        Assert.Equal(DeliveryAdmission.Admitted, await second);
        Assert.True(secondAdmitted);

        // Only now is the id committed.
        Assert.Equal(DeliveryAdmission.Duplicate, _verifier.TryAdmitDelivery("dup-1", () => throw new InvalidOperationException("must not admit twice")));
    }

    [Fact]
    public async Task DuplicateDeliveries_AgainstAFullQueue_AreAll503_NeverA204()
    {
        var (controller, queue) = Controller(capacity: 1);
        Assert.True(queue.TryEnqueue("filler", _ => Task.CompletedTask));

        var copies = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            var copy = new KeycloakWebhookController(_verifier, _secrets, _inbound, queue, _state, _audit, NullLogger<KeycloakWebhookController>.Instance);
            return await SendAsync(copy, Valid("dup-full"));
        })));
        Assert.All(copies, code => Assert.Equal(503, code));
        Assert.Equal(503, await SendAsync(controller, Valid("dup-full")));

        // Once there is room, the sender's retry is admitted exactly once.
        var (roomy, roomyQueue) = Controller(capacity: 4);
        Assert.Equal(204, await SendAsync(roomy, Valid("dup-full")));
        Assert.Equal(204, await SendAsync(roomy, Valid("dup-full")));
        Assert.True(roomyQueue.TryEnqueue("a", _ => Task.CompletedTask));
        Assert.True(roomyQueue.TryEnqueue("b", _ => Task.CompletedTask));
        Assert.True(roomyQueue.TryEnqueue("c", _ => Task.CompletedTask));
        Assert.False(roomyQueue.TryEnqueue("d", _ => Task.CompletedTask));
    }

    [Fact]
    public async Task PinnedRealmId_RefusesAWebhookFromAnotherRealmWithTheSameName()
    {
        var (controller, _) = Controller();

        // Not pinned yet: the realm name alone is checked.
        Assert.Equal(204, await SendAsync(controller, Valid("r-1")));

        await _state.PinRealmIdAsync("another-realm-uuid", CancellationToken.None);
        Assert.Equal(400, await SendAsync(controller, Valid("r-2")));

        // A missing realmId is refused too once a pin exists.
        var noRealmId = JsonNode.Parse(Body("r-3"))!.AsObject();
        noRealmId.Remove("realmId");
        Assert.Equal(400, await SendAsync(controller, new Delivery(noRealmId.ToJsonString(), "r-3", "USER_UPDATED")));

        // The id was not consumed by the refusals; with the matching pin it is accepted.
        var (fresh, _) = Controller();
        await _state.UpdateAsync(s => s.PinnedRealmId = "realm-uuid", CancellationToken.None);
        Assert.Equal(204, await SendAsync(fresh, Valid("r-2")));
    }

    [Theory]
    [InlineData("STRUCTURE_CHANGED", false, true)]
    [InlineData("USER_UPDATED", true, true)]
    [InlineData("USER_UPDATED", false, false)]
    public void FullReconcile_IsRequestedByStructureChangesOrTheFlag(string eventType, bool flag, bool expected)
    {
        var evt = new KeycloakWebhookEvent { EventType = eventType, RequiresFullReconcile = flag, UserId = "sub-1" };
        Assert.Equal(expected, evt.NeedsFullReconcile);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
