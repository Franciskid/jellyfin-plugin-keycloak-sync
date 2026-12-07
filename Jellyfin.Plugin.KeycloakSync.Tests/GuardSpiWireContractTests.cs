using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

/// <summary>
/// Pins the plugin to the Guard SPI's real wire format (keycloak-spi MediaBridgeResource): every fixture
/// below is the JSON the Java resource emits, and every deviation must be a protocol error, never a default.
/// </summary>
[Collection("PluginConfig")]
public sealed class GuardSpiWireContractTests : IDisposable
{
    private const string Base = "/realms/media/media-bridge/";

    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();

    public GuardSpiWireContractTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.BridgeClientId = "jellyfin-bridge";
            c.ManagedGroupName = "jellyfin-managed";
            c.JellyfinUserRole = "jellyfin-user";
            c.SeerrUserRole = "seerr-user";
        });
    }

    internal static JsonObject HealthFixture(string realm = "media", string status = "ok") => new()
    {
        ["status"] = status,
        ["version"] = "1.0.0",
        ["realm"] = realm,
        ["clientId"] = "jellyfin-bridge",
        ["managedGroup"] = "jellyfin-managed",
        ["managedGroupExists"] = true,
        ["allowedRoles"] = new JsonArray("jellyfin-user", "seerr-user"),
        ["allowedGroups"] = new JsonArray("jellyfin-managed"),
        ["webhookConfigured"] = true,
        ["listenerEnabled"] = true,
        ["adminEventsEnabled"] = false
    };

    internal static JsonObject UserFixture(string sub, string username = "alice", bool eligible = true, string? passwordSetup = null)
    {
        var user = new JsonObject
        {
            ["sub"] = sub,
            ["username"] = username,
            ["email"] = username + "@example.com",
            ["firstName"] = "Alice",
            ["lastName"] = "Example",
            ["enabled"] = true,
            ["emailVerified"] = false,
            ["createdTimestamp"] = 1700000000000L,
            ["federated"] = false,
            ["requiredActions"] = new JsonArray(),
            ["inManagedGroup"] = true,
            ["groups"] = new JsonArray("/jellyfin-managed"),
            ["effectiveRealmRoles"] = new JsonArray("jellyfin-user", "offline_access"),
            ["effectiveClientRoles"] = new JsonArray("account/view-profile"),
            ["eligibleForJellyfinMutation"] = eligible,
            ["refusalReasons"] = eligible ? new JsonArray() : new JsonArray("HAS_DISALLOWED_ROLE")
        };
        if (passwordSetup is not null)
        {
            user["passwordSetup"] = passwordSetup;
        }

        return user;
    }

    private static JsonObject Page(int first, int max, params JsonObject[] users)
    {
        var array = new JsonArray();
        foreach (var u in users)
        {
            array.Add(u);
        }

        return new JsonObject { ["first"] = first, ["max"] = max, ["count"] = users.Length, ["users"] = array };
    }

    private static HttpResponseMessage Json(JsonNode node, HttpStatusCode status = HttpStatusCode.OK)
        => StubHttpMessageHandler.Raw(node.ToJsonString(), status);

    private static HttpResponseMessage Error(string error, HttpStatusCode status, JsonObject? extra = null)
    {
        var body = extra ?? new JsonObject();
        body["error"] = error;
        return Json(body, status);
    }

    private (GuardSpiKeycloakAdminClient Client, StubHttpMessageHandler Handler) Build(Func<RecordedHttpRequest, string, HttpResponseMessage?> spi)
    {
        var handler = new StubHttpMessageHandler(req =>
        {
            var path = req.Uri.AbsolutePath;
            if (path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new
                {
                    issuer = "https://auth.example.com/realms/media",
                    token_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/token",
                    jwks_uri = "https://auth.example.com/realms/media/protocol/openid-connect/certs",
                    end_session_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/logout"
                });
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new { access_token = "bridge-token", expires_in = 300 });
            }

            if (path.StartsWith(Base, StringComparison.Ordinal))
            {
                return spi(req, path[Base.Length..]) ?? new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "bridge-sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        return (new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance), handler);
    }

    private static IEnumerable<RecordedHttpRequest> SpiCalls(StubHttpMessageHandler handler)
        => handler.Requests.Where(r => r.Uri.AbsolutePath.StartsWith(Base, StringComparison.Ordinal));

    // ------------------------------------------------------------------ health

    [Fact]
    public async Task Health_MapsEveryField_AndRoutesWritesOnlyWhenThePolicyMatches()
    {
        var (client, _) = Build((_, rel) => rel == "health" ? Json(HealthFixture()) : null);
        var probe = await client.ProbeHealthAsync(CancellationToken.None);

        Assert.Equal(GuardSpiProbeStatus.Healthy, probe.Status);
        var h = Assert.IsType<GuardSpiHealth>(probe.Health);
        Assert.Equal("1.0.0", h.Version);
        Assert.Equal("media", h.Realm);
        Assert.Equal("jellyfin-bridge", h.ClientId);
        Assert.Equal("jellyfin-managed", h.ManagedGroup);
        Assert.True(h.ManagedGroupExists);
        Assert.Equal(new[] { "jellyfin-user", "seerr-user" }, h.AllowedRoles);
        Assert.Equal(new[] { "jellyfin-managed" }, h.AllowedGroups);
        Assert.True(h.WebhookConfigured);
        Assert.True(h.ListenerEnabled);
        Assert.False(h.AdminEventsEnabled);
        Assert.Empty(probe.PolicyMismatches);
        Assert.True(probe.CanRouteWrites);
    }

    [Fact]
    public async Task Health_PolicyMismatch_BlocksWrites()
    {
        var (client, _) = Build((_, rel) => rel == "health" ? Json(HealthFixture(realm: "other")) : null);
        var probe = await client.ProbeHealthAsync(CancellationToken.None);

        Assert.Equal(GuardSpiProbeStatus.Healthy, probe.Status);
        Assert.Contains(probe.PolicyMismatches, m => m.Contains("realm", StringComparison.Ordinal));
        Assert.False(probe.CanRouteWrites);
    }

    [Theory]
    [InlineData(404, "{\"error\":\"not found\"}", GuardSpiProbeStatus.Absent)]
    [InlineData(401, "{\"error\":\"unauthorized\"}", GuardSpiProbeStatus.Unauthorized)]
    [InlineData(403, "{\"error\":\"forbidden\"}", GuardSpiProbeStatus.Unauthorized)]
    [InlineData(500, "{\"error\":\"boom\"}", GuardSpiProbeStatus.Unhealthy)]
    [InlineData(503, "", GuardSpiProbeStatus.Unhealthy)]
    public async Task Health_DistinguishesAbsentUnauthorizedAndUnhealthy(int status, string body, GuardSpiProbeStatus expected)
    {
        var (client, _) = Build((_, rel) => rel == "health" ? StubHttpMessageHandler.Raw(body, (HttpStatusCode)status) : null);
        var probe = await client.ProbeHealthAsync(CancellationToken.None);
        Assert.Equal(expected, probe.Status);
        Assert.Equal(status, probe.HttpStatus);
        Assert.False(probe.CanRouteWrites);
        Assert.False(probe.CanRouteReads);
    }

    [Fact]
    public async Task Health_MissingFieldOrNonOkStatus_IsUnhealthy()
    {
        var partial = HealthFixture();
        partial.Remove("adminEventsEnabled");
        var (client, _) = Build((_, rel) => rel == "health" ? Json(partial) : null);
        var probe = await client.ProbeHealthAsync(CancellationToken.None);
        Assert.Equal(GuardSpiProbeStatus.Unhealthy, probe.Status);
        Assert.Contains("adminEventsEnabled", probe.Detail, StringComparison.Ordinal);

        var (degraded, _) = Build((_, rel) => rel == "health" ? Json(HealthFixture(status: "degraded")) : null);
        Assert.Equal(GuardSpiProbeStatus.Unhealthy, (await degraded.ProbeHealthAsync(CancellationToken.None)).Status);
    }

    // ------------------------------------------------------------------ GET /users/{sub}

    [Fact]
    public async Task LookupUser_MapsTheFlatObject()
    {
        var (client, _) = Build((_, rel) => rel == "users/sub-1" ? Json(UserFixture("sub-1")) : null);
        var lookup = await client.LookupUserAsync("sub-1", CancellationToken.None);

        Assert.Equal(KeycloakLookupStatus.Found, lookup.Status);
        var user = Assert.IsType<KeycloakUser>(lookup.User);
        Assert.Equal("sub-1", user.Id);
        Assert.Equal("alice", user.Username);
        Assert.True(user.Enabled);
        Assert.Null(user.FederationLink);
        var verdict = Assert.IsType<GuardSpiVerdict>(lookup.GuardVerdict);
        Assert.True(verdict.Eligible);
        Assert.True(verdict.InManagedGroup);
        Assert.Equal(new[] { "/jellyfin-managed" }, verdict.Groups);
        Assert.Equal(new[] { "account/view-profile" }, verdict.EffectiveClientRoles);
    }

    [Fact]
    public async Task LookupUser_ADifferentSub_FailsClosed_AndNeverReportsFound()
    {
        var (client, _) = Build((_, rel) => rel == "users/sub-1" ? Json(UserFixture("sub-OTHER")) : null);
        var lookup = await client.LookupUserAsync("sub-1", CancellationToken.None);

        Assert.Equal(KeycloakLookupStatus.Error, lookup.Status);
        Assert.Null(lookup.User);
        Assert.Contains("protocol error", lookup.Error!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LookupUser_MalformedObject_IsAProtocolError_NotFoundWithNull()
    {
        var broken = UserFixture("sub-1");
        broken.Remove("eligibleForJellyfinMutation");
        var (client, _) = Build((_, rel) => rel == "users/sub-1" ? Json(broken) : null);
        var lookup = await client.LookupUserAsync("sub-1", CancellationToken.None);

        Assert.Equal(KeycloakLookupStatus.Error, lookup.Status);
        Assert.Null(lookup.User);

        // Eligible with refusal reasons is self-contradictory.
        var contradictory = UserFixture("sub-1");
        contradictory["refusalReasons"] = new JsonArray("X");
        var (client2, _) = Build((_, rel) => rel == "users/sub-1" ? Json(contradictory) : null);
        Assert.Equal(KeycloakLookupStatus.Error, (await client2.LookupUserAsync("sub-1", CancellationToken.None)).Status);
    }

    [Theory]
    [InlineData("User not found", KeycloakLookupStatus.UserNotFound)]
    [InlineData("Realm not found", KeycloakLookupStatus.OtherNotFound)]
    public async Task LookupUser_Only_UserNotFound_MeansGone(string error, KeycloakLookupStatus expected)
    {
        var (client, _) = Build((_, rel) => rel == "users/sub-1" ? Error(error, HttpStatusCode.NotFound) : null);
        var lookup = await client.LookupUserAsync("sub-1", CancellationToken.None);
        Assert.Equal(expected, lookup.Status);
        Assert.Null(lookup.User);
    }

    [Fact]
    public async Task LookupUser_ABare404_IsNotAUserDeletion()
    {
        var (client, _) = Build((_, rel) => rel == "users/sub-1" ? StubHttpMessageHandler.Raw("<html>404</html>", HttpStatusCode.NotFound, "text/html") : null);
        Assert.Equal(KeycloakLookupStatus.OtherNotFound, (await client.LookupUserAsync("sub-1", CancellationToken.None)).Status);
    }

    // ------------------------------------------------------------------ GET /users (paging and exact lookups)

    [Fact]
    public async Task Health_MapsTheImmutableRealmId_WhenTheSpiReportsIt()
    {
        var fixture = HealthFixture();
        fixture["realmId"] = "9f1c-realm-uuid";
        var (client, _) = Build((req, rel) => rel == "health" ? Json(fixture) : null);

        var probe = await client.ProbeHealthAsync(CancellationToken.None);

        Assert.Equal(GuardSpiProbeStatus.Healthy, probe.Status);
        Assert.Equal("9f1c-realm-uuid", probe.Health!.RealmId);

        // Older SPI builds omit it: still healthy, no realm id.
        var (older, _) = Build((req, rel) => rel == "health" ? Json(HealthFixture()) : null);
        Assert.Null((await older.ProbeHealthAsync(CancellationToken.None)).Health!.RealmId);
    }

    [Fact]
    public async Task LookupUser_ServiceAccount403_IsProtected_NeverUserNotFound()
    {
        var (client, _) = Build((req, rel) => rel == "users/svc-1"
            ? Error("Protected service account", HttpStatusCode.Forbidden, new JsonObject { ["reason"] = "SERVICE_ACCOUNT" })
            : rel == "users/other-403" ? Error("Token was not issued to the media bridge client", HttpStatusCode.Forbidden) : null);

        var lookup = await client.LookupUserAsync("svc-1", CancellationToken.None);
        Assert.Equal(KeycloakLookupStatus.Protected, lookup.Status);
        Assert.Null(lookup.User);
        await Assert.ThrowsAsync<KeycloakApiException>(() => client.GetVerdictAsync("svc-1", CancellationToken.None));

        // Any other 403 is an error, not protected, and certainly not a deletion.
        Assert.Equal(KeycloakLookupStatus.Error, (await client.LookupUserAsync("other-403", CancellationToken.None)).Status);
    }

    [Fact]
    public async Task ListManagedMembers_FollowsHasMore_AcrossASliceOfOnlyFilteredServiceAccounts()
    {
        static JsonObject WithMore(JsonObject page, int raw, bool more)
        {
            page["rawCount"] = raw;
            page["hasMore"] = more;
            return page;
        }

        var (client, handler) = Build((req, rel) =>
        {
            if (!rel.StartsWith("users", StringComparison.Ordinal) || req.Uri.Query.Length == 0)
            {
                return null;
            }

            return req.Uri.Query switch
            {
                "?first=0&max=100" => Json(WithMore(Page(0, 100, UserFixture("s1", "a"), UserFixture("s2", "b")), 100, true)),
                "?first=100&max=100" => Json(WithMore(Page(100, 100), 100, true)), // only service accounts in this slice
                "?first=200&max=100" => Json(WithMore(Page(200, 100, UserFixture("s3", "c")), 40, false)),
                "?first=300&max=100" => throw new InvalidOperationException("paging must stop when hasMore is false"),
                _ => null
            };
        });

        var members = await client.ListManagedMembersAsync(CancellationToken.None);

        Assert.Equal(new[] { "s1", "s2", "s3" }, members.Select(m => m.User.Id));
        Assert.Equal(3, SpiCalls(handler).Count());
    }

    [Fact]
    public async Task ListManagedMembers_UsesRawCountWhenHasMoreIsAbsent_AndRejectsAnImpossibleRawCount()
    {
        var (client, handler) = Build((req, rel) =>
        {
            if (!rel.StartsWith("users", StringComparison.Ordinal) || req.Uri.Query.Length == 0)
            {
                return null;
            }

            var empty = Page(0, 100);
            empty["rawCount"] = 100;
            var last = Page(100, 100, UserFixture("s9", "z"));
            last["rawCount"] = 7;
            return req.Uri.Query switch
            {
                "?first=0&max=100" => Json(empty),
                "?first=100&max=100" => Json(last),
                _ => null
            };
        });
        Assert.Equal(new[] { "s9" }, (await client.ListManagedMembersAsync(CancellationToken.None)).Select(m => m.User.Id));
        Assert.Equal(2, SpiCalls(handler).Count());

        var (bad, _) = Build((req, rel) =>
        {
            var page = Page(0, 100);
            page["rawCount"] = 101;
            return rel.StartsWith("users", StringComparison.Ordinal) ? Json(page) : null;
        });
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => bad.ListManagedMembersPageAsync(0, 100, CancellationToken.None));
        Assert.True(ex.IsProtocolError);
    }

    [Fact]
    public async Task Create_A201WithAnUnreadableBody_SurfacesTheLocationIdAsAnUnknownOutcome()
    {
        var (client, _) = Build((req, rel) =>
        {
            if (req.Method != HttpMethod.Post || rel != "users")
            {
                return null;
            }

            var response = StubHttpMessageHandler.Raw("{not json", HttpStatusCode.Created);
            response.Headers.Location = new Uri("https://auth.example.com/realms/media/media-bridge/users/committed-sub");
            return response;
        });

        var ex = await Assert.ThrowsAsync<GuardSpiCreateOutcomeUnknownException>(() => client.CreateMediaUserAsync(NewUser(), CancellationToken.None));
        Assert.Equal("committed-sub", ex.Sub);
        Assert.Equal("alice", ex.Username);
        Assert.Contains("look it up", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Create_ALocationThatDisagreesWithTheBody_IsAProtocolError()
    {
        var (client, _) = Build((req, rel) =>
        {
            if (req.Method != HttpMethod.Post || rel != "users")
            {
                return null;
            }

            var response = Json(UserFixture("body-sub", passwordSetup: "password_set"), HttpStatusCode.Created);
            response.Headers.Location = new Uri("https://auth.example.com/realms/media/media-bridge/users/other-sub");
            return response;
        });

        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.CreateMediaUserAsync(NewUser(), CancellationToken.None));
        Assert.True(ex.IsProtocolError);
    }

    [Fact]
    public async Task ListManagedMembers_PagesUntilAnEmptyPage_NotUntilAShortPage()
    {
        var (client, handler) = Build((req, rel) =>
        {
            if (!rel.StartsWith("users", StringComparison.Ordinal) || req.Uri.Query.Length == 0)
            {
                return null;
            }

            return req.Uri.Query switch
            {
                "?first=0&max=100" => Json(Page(0, 100, UserFixture("s1", "a"), UserFixture("s2", "b"))),
                "?first=100&max=100" => Json(Page(100, 100, UserFixture("s3", "c"))),
                "?first=200&max=100" => Json(Page(200, 100)),
                _ => null
            };
        });

        var members = await client.ListManagedMembersAsync(CancellationToken.None);

        Assert.Equal(new[] { "s1", "s2", "s3" }, members.Select(m => m.User.Id));
        Assert.Equal(3, SpiCalls(handler).Count());
        Assert.DoesNotContain(handler.Requests, r => r.Uri.AbsolutePath.Contains("managed-members", StringComparison.Ordinal));
        Assert.DoesNotContain(handler.Requests, r => r.Uri.AbsolutePath.Contains("/groups", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ListManagedMembersPage_ClampsToTheSpiCap()
    {
        var (client, handler) = Build((req, _) => req.Uri.Query == "?first=0&max=500" ? Json(Page(0, 500)) : null);
        var page = await client.ListManagedMembersPageAsync(0, 10_000, CancellationToken.None);
        Assert.Equal(500, page.Max);
        Assert.Contains(SpiCalls(handler), r => r.Uri.Query == "?first=0&max=500");
    }

    [Fact]
    public async Task ListManagedMembersPage_RejectsMalformedEnvelopes()
    {
        var noCount = Page(0, 100, UserFixture("s1"));
        noCount.Remove("count");
        var (c1, _) = Build((_, _) => Json(noCount));
        Assert.True((await Assert.ThrowsAsync<KeycloakApiException>(() => c1.ListManagedMembersPageAsync(0, 100, CancellationToken.None))).IsProtocolError);

        var wrongCount = Page(0, 100, UserFixture("s1"));
        wrongCount["count"] = 5;
        var (c2, _) = Build((_, _) => Json(wrongCount));
        Assert.True((await Assert.ThrowsAsync<KeycloakApiException>(() => c2.ListManagedMembersPageAsync(0, 100, CancellationToken.None))).IsProtocolError);

        var wrongEcho = Page(100, 100);
        var (c3, _) = Build((_, _) => Json(wrongEcho));
        Assert.True((await Assert.ThrowsAsync<KeycloakApiException>(() => c3.ListManagedMembersPageAsync(0, 100, CancellationToken.None))).IsProtocolError);

        var (c4, _) = Build((_, _) => Json(new JsonArray(UserFixture("s1"))));
        await Assert.ThrowsAsync<KeycloakApiException>(() => c4.ListManagedMembersPageAsync(0, 100, CancellationToken.None));
    }

    [Fact]
    public async Task ListManagedMembers_412MissingGroup_IsPreserved()
    {
        var (client, _) = Build((_, _) => Error("Managed group not found", HttpStatusCode.PreconditionFailed));
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.ListManagedMembersAsync(CancellationToken.None));
        Assert.Equal(412, ex.StatusCode);
        Assert.Equal("Managed group not found", ex.GuardError?.Error);
        Assert.False(ex.IsProtocolError);
    }

    [Theory]
    [InlineData("sub", "s1")]
    [InlineData("username", "alice")]
    [InlineData("email", "alice@example.com")]
    public async Task LookupBy_UsesExactQueryParameters(string field, string value)
    {
        var (client, handler) = Build((_, _) => Json(Page(0, 1, UserFixture("s1"))));
        var found = await client.LookupByAsync(field, value, CancellationToken.None);

        Assert.Equal("s1", found!.User.Id);
        var call = Assert.Single(SpiCalls(handler));
        Assert.Equal("?" + field + "=" + Uri.EscapeDataString(value), call.Uri.Query);
    }

    [Fact]
    public async Task LookupBySub_ReturningAnotherUser_IsAProtocolError()
    {
        var (client, _) = Build((_, _) => Json(Page(0, 1, UserFixture("someone-else"))));
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.LookupByAsync("sub", "s1", CancellationToken.None));
        Assert.True(ex.IsProtocolError);
    }

    [Fact]
    public async Task LookupBy_EmptyEnvelope_IsNotFound()
    {
        var (client, _) = Build((_, _) => Json(Page(0, 1)));
        Assert.Null(await client.LookupByAsync("username", "nobody", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => client.LookupByAsync("search", "x", CancellationToken.None));
    }

    // ------------------------------------------------------------------ POST /users

    private static CreateKeycloakUserRequest NewUser(string? password = "S3cret!pass", bool email = false) => new()
    {
        Username = "alice",
        Email = "alice@example.com",
        FirstName = "Alice",
        LastName = "Example",
        Password = email ? null : password,
        SendUpdatePasswordEmail = email,
        RealmRoles = new List<string> { "jellyfin-user" }
    };

    [Fact]
    public async Task Create_SendsTheDocumentedBody_NeverEmailVerified_AndParsesTheResult()
    {
        var (client, handler) = Build((req, rel) => req.Method == HttpMethod.Post && rel == "users"
            ? Json(UserFixture("new-sub", passwordSetup: "password_set"), HttpStatusCode.Created)
            : null);

        var result = await client.CreateMediaUserAsync(NewUser(), CancellationToken.None);
        Assert.Equal("new-sub", result.Sub);
        Assert.Equal("password_set", result.PasswordSetup);

        var call = Assert.Single(SpiCalls(handler));
        using var body = JsonDocument.Parse(call.Body!);
        var root = body.RootElement;
        Assert.Equal("alice", root.GetProperty("username").GetString());
        Assert.Equal("alice@example.com", root.GetProperty("email").GetString());
        Assert.Equal("Alice", root.GetProperty("firstName").GetString());
        Assert.Equal("Example", root.GetProperty("lastName").GetString());
        Assert.Equal("S3cret!pass", root.GetProperty("password").GetString());
        Assert.Equal(new[] { "jellyfin-user" }, root.GetProperty("roles").EnumerateArray().Select(e => e.GetString()));
        Assert.False(root.TryGetProperty("emailVerified", out _));
        Assert.False(root.TryGetProperty("sendUpdatePasswordEmail", out _));
    }

    [Fact]
    public async Task Create_WithUpdatePasswordEmail_SendsTheFlagInsteadOfAPassword()
    {
        var (client, handler) = Build((_, _) => Json(UserFixture("new-sub", passwordSetup: "email_queued"), HttpStatusCode.Created));
        var result = await client.CreateMediaUserAsync(NewUser(email: true), CancellationToken.None);
        Assert.Equal("email_queued", result.PasswordSetup);

        using var body = JsonDocument.Parse(Assert.Single(SpiCalls(handler)).Body!);
        Assert.True(body.RootElement.GetProperty("sendUpdatePasswordEmail").GetBoolean());
        Assert.False(body.RootElement.TryGetProperty("password", out _));
    }

    [Theory]
    [InlineData(HttpStatusCode.OK)]
    [InlineData(HttpStatusCode.NoContent)]
    public async Task Create_RequiresExactly201(HttpStatusCode status)
    {
        var (client, _) = Build((_, _) => Json(UserFixture("new-sub", passwordSetup: "password_set"), status));
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.CreateMediaUserAsync(NewUser(), CancellationToken.None));
        Assert.True(ex.IsProtocolError);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("weird")]
    [InlineData("none")]
    public async Task Create_RejectsAMissingUnknownOrInconsistentPasswordSetup(string? setup)
    {
        var (client, _) = Build((_, _) => Json(UserFixture("new-sub", passwordSetup: setup), HttpStatusCode.Created));
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.CreateMediaUserAsync(NewUser(), CancellationToken.None));
        Assert.True(ex.IsProtocolError);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "Invalid username")]
    [InlineData(HttpStatusCode.Forbidden, "Role not allowed")]
    [InlineData(HttpStatusCode.Conflict, "User exists with same username")]
    [InlineData(HttpStatusCode.PreconditionFailed, "Managed group not found")]
    [InlineData(HttpStatusCode.InternalServerError, "Internal error")]
    public async Task Create_PreservesStructuredErrors(HttpStatusCode status, string error)
    {
        var (client, _) = Build((_, _) => Error(error, status, new JsonObject { ["field"] = "username", ["disallowedRoles"] = new JsonArray("admin") }));
        var ex = await Assert.ThrowsAsync<KeycloakApiException>(() => client.CreateMediaUserAsync(NewUser(), CancellationToken.None));
        Assert.Equal((int)status, ex.StatusCode);
        Assert.False(ex.IsProtocolError);
        Assert.Equal(error, ex.GuardError?.Error);
        Assert.Equal("username", ex.GuardError?.Field);
        Assert.Contains("disallowedRoles=admin", ex.Message, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ PUT password, DELETE

    [Fact]
    public async Task SetPasswordAndDelete_RequireExactly204()
    {
        var (ok, okHandler) = Build((_, _) => new HttpResponseMessage(HttpStatusCode.NoContent));
        await ok.SetPasswordAsync("s1", "pw", CancellationToken.None);
        await ok.DeleteUserAsync("s1", CancellationToken.None);
        Assert.Contains(SpiCalls(okHandler), r => r.Method == HttpMethod.Put && r.Uri.AbsolutePath == Base + "users/s1/password");
        Assert.Contains(SpiCalls(okHandler), r => r.Method == HttpMethod.Delete && r.Uri.AbsolutePath == Base + "users/s1");

        var (twoHundred, _) = Build((_, _) => Json(new JsonObject()));
        Assert.True((await Assert.ThrowsAsync<KeycloakApiException>(() => twoHundred.SetPasswordAsync("s1", "pw", CancellationToken.None))).IsProtocolError);
        Assert.True((await Assert.ThrowsAsync<KeycloakApiException>(() => twoHundred.DeleteUserAsync("s1", CancellationToken.None))).IsProtocolError);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "Password policy not met")]
    [InlineData(HttpStatusCode.Forbidden, "User is not eligible")]
    [InlineData(HttpStatusCode.NotFound, "User not found")]
    [InlineData(HttpStatusCode.InternalServerError, "Internal error")]
    public async Task SetPasswordAndDelete_PreserveErrorStatus_WithoutRealmManagementHints(HttpStatusCode status, string error)
    {
        var (client, _) = Build((_, _) => Error(error, status));
        var pw = await Assert.ThrowsAsync<KeycloakApiException>(() => client.SetPasswordAsync("s1", "pw", CancellationToken.None));
        var del = await Assert.ThrowsAsync<KeycloakApiException>(() => client.DeleteUserAsync("s1", CancellationToken.None));

        foreach (var ex in new[] { pw, del })
        {
            Assert.Equal((int)status, ex.StatusCode);
            Assert.Equal(error, ex.GuardError?.Error);
            Assert.DoesNotContain("realm-management", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("manage-users", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void TryParseError_ReadsTheStructuredFields()
    {
        var error = GuardSpiKeycloakAdminClient.TryParseError("""{"error":"User not found"}""");
        Assert.True(error!.IsUserNotFound);
        Assert.Null(GuardSpiKeycloakAdminClient.TryParseError("not json"));
        Assert.Null(GuardSpiKeycloakAdminClient.TryParseError("{}"));
        Assert.Null(GuardSpiKeycloakAdminClient.TryParseError(null));
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
