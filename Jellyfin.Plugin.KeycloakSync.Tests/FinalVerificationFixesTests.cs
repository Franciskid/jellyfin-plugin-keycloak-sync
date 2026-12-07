using System.Net;
using System.Text.Json.Nodes;
using Jellyfin.Plugin.KeycloakSync.Api;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Diagnostics;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

/// <summary>Regression tests for the stock-client, router, token, resolver, smoke-test and poller fixes.</summary>
[Collection("PluginConfig")]
public sealed class FinalVerificationFixesTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();

    public FinalVerificationFixesTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        Configure();
    }

    // ------------------------------------------------------------------ stock client

    [Fact]
    public async Task ListClients_IsCachedForReads_ButAMutationAuditBypassesTheCache()
    {
        var (standard, handler, _) = BuildStock(_ => null);

        await standard.ListClientsAsync(CancellationToken.None);
        await standard.ListClientsAsync(CancellationToken.None);
        Assert.Equal(1, Count(handler, "/admin/realms/media/clients"));

        await standard.ListClientsAsync(bypassCache: true, CancellationToken.None);
        Assert.Equal(2, Count(handler, "/admin/realms/media/clients"));

        // The service-account inventory follows the same rule (and re-reads the clients it depends on).
        await standard.GetServiceAccountUserIdsAsync(CancellationToken.None);
        var cachedClients = Count(handler, "/admin/realms/media/clients");
        await standard.GetServiceAccountUserIdsAsync(bypassCache: true, CancellationToken.None);
        Assert.Equal(cachedClients + 1, Count(handler, "/admin/realms/media/clients"));
        Assert.Equal(2, Count(handler, "/admin/realms/media/clients/cid-app/service-account-user"));
    }

    [Fact]
    public async Task EvaluateAsync_ForAMutation_SeesAServiceAccountAddedAfterTheCacheWasFilled()
    {
        var withNewClient = false;
        var (standard, handler, router) = BuildStock(req =>
        {
            var path = req.Uri.AbsolutePath;
            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
            {
                var clients = new List<KeycloakClient> { new() { Id = "cid-rm", ClientId = "realm-management", ServiceAccountsEnabled = false } };
                if (withNewClient)
                {
                    clients.Add(new KeycloakClient { Id = "cid-new", ClientId = "new-app", ServiceAccountsEnabled = true });
                }

                return StubHttpMessageHandler.Json(clients);
            }

            if (path.EndsWith("/clients/cid-new/service-account-user", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-alice", Username = "service-account-new-app" });
            }

            return null;
        });
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);

        // A cycle read fills the cache (no service account yet).
        await evaluator.EvaluateObservedAsync("sub-alice", standard, CancellationToken.None);
        var before = Count(handler, "/admin/realms/media/clients");

        // Moments later alice is promoted to the service account of a brand-new client.
        withNewClient = true;
        var evaluation = await evaluator.EvaluateAsync("sub-alice", CancellationToken.None);

        Assert.True(Count(handler, "/admin/realms/media/clients") > before);
        Assert.False(evaluation.Eligible);
        Assert.Equal("(verified via service-account-user)", evaluation.User?.ServiceAccountClientId);
    }

    [Fact]
    public async Task BoundClient_UsesTheSnapshotEndpoints_NotTheLiveDiscovery()
    {
        var (standard, handler, _) = BuildStock(req => req.Uri.Host == "pinned.example.com"
            ? StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-x", Username = "x", Enabled = true })
            : null);
        var endpoints = new OidcEndpoints
        {
            Issuer = "https://auth.example.com/realms/media",
            ExpectedIssuer = "https://auth.example.com/realms/media",
            AdminRealmBaseUrl = "https://pinned.example.com/admin/realms/media",
            RealmBaseUrl = "https://pinned.example.com/realms/media",
            TokenEndpoint = "https://auth.example.com/realms/media/protocol/openid-connect/token"
        };

        var bound = standard.Bind(new KeycloakConnectionSnapshot("fp", endpoints));
        var lookup = await bound.LookupUserAsync("sub-x", CancellationToken.None);

        Assert.Equal(KeycloakLookupStatus.Found, lookup.Status);
        Assert.Contains(handler.Requests, r => r.Uri.Host == "pinned.example.com" && r.Uri.AbsolutePath.EndsWith("/users/sub-x", StringComparison.Ordinal));
        Assert.Same(endpoints, bound.BoundSnapshot!.Endpoints);

        // An unverified discovery result can never be bound.
        endpoints.Issuer = "https://evil.example.com/realms/media";
        Assert.Throws<OidcConfigurationException>(() => standard.Bind(new KeycloakConnectionSnapshot("fp", endpoints)));
    }

    [Fact]
    public async Task ProbeReadEndpoints_ReportsALiveReadFailure_EvenWhenTheTokenClaimsTheRoles()
    {
        var (standard, _, _) = BuildStock(req => req.Uri.AbsolutePath.EndsWith("/admin/realms/media/groups", StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.Forbidden)
            : req.Uri.AbsolutePath.EndsWith("/admin/realms/media/users", StringComparison.Ordinal)
                ? StubHttpMessageHandler.Json(Array.Empty<KeycloakUser>())
                : null);

        var failures = await standard.ProbeReadEndpointsAsync(CancellationToken.None);

        var failure = Assert.Single(failures);
        Assert.Contains("/groups", failure, StringComparison.Ordinal);
        Assert.Contains("403", failure, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ router

    [Fact]
    public async Task DedicatedRealm_UserCountIsNotReducedByServiceAccounts_AndOnlyHumanMembersCount()
    {
        Configure(c => c.OutboundMode = OutboundMutationMode.DedicatedRealm);
        var members = new[] { new KeycloakUser { Id = "u1", Username = "u1" }, new KeycloakUser { Id = "u2", Username = "u2" } };
        var count = 2;
        var (_, _, router) = BuildStock(req =>
        {
            var path = req.Uri.AbsolutePath;
            if (path.EndsWith("/admin/realms/media/users/count", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Raw(count.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            if (path.EndsWith("/admin/realms/media/groups", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
            }

            return path.EndsWith("/admin/realms/media/groups/g1/members", StringComparison.Ordinal) ? StubHttpMessageHandler.Json(members) : null;
        });

        // 2 users (Keycloak's count already excludes the realm's service account) == 2 managed members.
        Assert.True((await router.GetMutatorAsync(CancellationToken.None)).Available);

        // A service account in the managed group is not a human member.
        members = new[] { members[0], new KeycloakUser { Id = "sa", Username = "service-account-app", ServiceAccountClientId = "app" } };
        count = 1;
        Assert.True((await router.GetMutatorAsync(CancellationToken.None)).Available);

        // A human outside the managed group: refused, whatever is acknowledged.
        count = 2;
        Configure(c =>
        {
            c.OutboundMode = OutboundMutationMode.DedicatedRealm;
            c.AcknowledgeDedicatedRealm = true;
        });
        var refused = await router.GetMutatorAsync(CancellationToken.None);
        Assert.False(refused.Available);
        Assert.Contains("Guard SPI", refused.Reason, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ ROPC logout context

    [Fact]
    public async Task RopcLogout_UsesTheOriginatingEndpointAndClient_AndRetriesATransientFailureOnce()
    {
        var logoutCalls = 0;
        var (_, handler, _, tokens) = BuildStockWithTokens(req =>
        {
            if (req.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal) && req.Body?.Contains("grant_type=password", StringComparison.Ordinal) == true)
            {
                return StubHttpMessageHandler.Json(new { access_token = "at", refresh_token = "rt-1" });
            }

            if (req.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal))
            {
                return ++logoutCalls == 1 ? new HttpResponseMessage(HttpStatusCode.BadGateway) : new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return null;
        });

        var ropc = await tokens.PasswordGrantAsync("alice", "pw", null, CancellationToken.None);
        Assert.Equal("jellyfin-auth", ropc.LogoutContext!.ClientId);
        Assert.DoesNotContain("auth-sec", ropc.LogoutContext.ToString(), StringComparison.Ordinal);

        // The configuration changes between the grant and the logout.
        Configure(c =>
        {
            c.AuthClientId = "another-client";
            c.KeycloakPublicUrl = "https://moved.example.com";
        });

        Assert.True(await tokens.LogoutAsync(ropc, "alice", CancellationToken.None));
        var logouts = handler.Requests.Where(r => r.Uri.AbsolutePath.EndsWith("/logout", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, logouts.Count);
        Assert.All(logouts, r =>
        {
            Assert.Equal("auth.example.com", r.Uri.Host);
            Assert.Contains("client_id=jellyfin-auth", r.Body, StringComparison.Ordinal);
            Assert.Contains("refresh_token=rt-1", r.Body, StringComparison.Ordinal);
        });
    }

    // ------------------------------------------------------------------ link resolver

    [Fact]
    public async Task LinkResolver_APickedOpaqueSub_IsResolvedExactly_AndNeverSearched()
    {
        var reader = new Mock<IKeycloakAdminClient>(MockBehavior.Strict);
        reader.Setup(r => r.LookupUserAsync("f:ldap:alice", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new KeycloakUserLookup { Status = KeycloakLookupStatus.Found, User = new KeycloakUser { Id = "f:ldap:alice", Username = "alice" } });

        var user = await KeycloakSyncAdminController.ResolveKeycloakUserAsync(reader.Object, "f:ldap:alice", "alice", CancellationToken.None);

        Assert.Equal("f:ldap:alice", user?.Id);
        reader.Verify(r => r.SearchUsersAsync(It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<int>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task LinkResolver_APickedSubThatVanished_IsNotReplacedBySomeoneFoundBySearch()
    {
        var reader = new Mock<IKeycloakAdminClient>(MockBehavior.Strict);
        reader.Setup(r => r.LookupUserAsync("gone-sub", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new KeycloakUserLookup { Status = KeycloakLookupStatus.UserNotFound });

        Assert.Null(await KeycloakSyncAdminController.ResolveKeycloakUserAsync(reader.Object, "gone-sub", "alice", CancellationToken.None));
        reader.Verify(r => r.SearchUsersAsync(It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<int>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task LinkResolver_ATypedIdentifier_TriesTheExactSubFirst_ThenAnExactSearch()
    {
        var reader = new Mock<IKeycloakAdminClient>(MockBehavior.Strict);
        reader.Setup(r => r.LookupUserAsync("opaque-123", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new KeycloakUserLookup { Status = KeycloakLookupStatus.Found, User = new KeycloakUser { Id = "opaque-123", Username = "bob" } });
        reader.Setup(r => r.LookupUserAsync("alice", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new KeycloakUserLookup { Status = KeycloakLookupStatus.UserNotFound });
        reader.Setup(r => r.SearchUsersAsync("alice", true, 5, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { new KeycloakUser { Id = "sub-alice", Username = "alice" } });
        reader.Setup(r => r.LookupUserAsync("flaky", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new KeycloakUserLookup { Status = KeycloakLookupStatus.Error });

        Assert.Equal("opaque-123", (await KeycloakSyncAdminController.ResolveKeycloakUserAsync(reader.Object, null, "opaque-123", CancellationToken.None))?.Id);
        Assert.Equal("sub-alice", (await KeycloakSyncAdminController.ResolveKeycloakUserAsync(reader.Object, null, "alice", CancellationToken.None))?.Id);

        // Indeterminate lookups never fall back to a guess.
        Assert.Null(await KeycloakSyncAdminController.ResolveKeycloakUserAsync(reader.Object, null, "flaky", CancellationToken.None));
        reader.Verify(r => r.SearchUsersAsync("opaque-123", It.IsAny<bool>(), It.IsAny<int>(), It.IsAny<CancellationToken>()), Times.Never);
        reader.Verify(r => r.SearchUsersAsync("flaky", It.IsAny<bool>(), It.IsAny<int>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task FindSuggestedMatches_FindsExactMatches_IncludesHiddenLoginScreenUsers_SkipsExcludedAndLinked_AndReportsReadinessAndBreakGlass()
    {
        var francois = UserFactory.Create("francois", keycloakProvider: false, isAdmin: true, isHidden: true);
        var maman = UserFactory.Create("maman", keycloakProvider: false, isHidden: true);
        var alreadyLinked = UserFactory.Create("linked-user", keycloakProvider: true);
        var shareGuest = UserFactory.Create("share-guest1", keycloakProvider: false, isHidden: true);
        var localOnly = UserFactory.Create("tv-kids", keycloakProvider: false, isHidden: true);

        var links = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        await links.AddAsync(new Jellyfin.Plugin.KeycloakSync.Models.LinkRecord
        {
            JellyfinUserId = alreadyLinked.Id,
            KeycloakSub = "sub-linked",
            KeycloakUsername = "linked-user",
            LinkedAtUtc = DateTime.UtcNow
        }, CancellationToken.None);

        var reader = new Mock<IKeycloakAdminClient>(MockBehavior.Strict);
        reader.Setup(r => r.SearchUsersAsync("francois", true, 2, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { new KeycloakUser { Id = "sub-francois", Username = "francois", Email = "f@example.com", Enabled = true } });
        reader.Setup(r => r.SearchUsersAsync("maman", true, 2, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { new KeycloakUser { Id = "sub-maman", Username = "Maman", Email = "m@example.com", Enabled = true } });
        reader.Setup(r => r.SearchUsersAsync("tv-kids", true, 2, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<KeycloakUser>());

        var evals = new Dictionary<string, ObservedSubject>
        {
            ["sub-francois"] = new()
            {
                Evaluation = new GuardEvaluation { Exists = true, RolesKnown = true, HasJellyfinRole = true, Eligible = false }
            },
            ["sub-maman"] = new()
            {
                Evaluation = new GuardEvaluation { Exists = true, RolesKnown = true, HasJellyfinRole = false, Eligible = true }
            }
        };

        // Case 1: francois is the ONLY local admin -> CanLink=false with break-glass reason; maman matches with missing-role warning.
        // Users with IsHidden=true ("Hide this user from login screens") MUST still be matched; share-* and linked users are skipped.
        var (matchesOnlyAdmin, checkedCount) = await KeycloakSyncAdminController.FindSuggestedMatchesAsync(
            new[] { francois, maman, alreadyLinked, shareGuest, localOnly },
            links,
            reader.Object,
            (sub, _) => Task.FromResult(evals[sub]),
            _ => false,
            _paths.PluginConfigurationsPath,
            Plugin.Config,
            CancellationToken.None);

        Assert.Equal(3, checkedCount);
        Assert.Equal(2, matchesOnlyAdmin.Count);

        var adminMatch = Assert.Single(matchesOnlyAdmin, m => m.JellyfinUsername == "francois");
        Assert.True(adminMatch.IsAdministrator);
        Assert.False(adminMatch.CanLink);
        Assert.Contains("break-glass", adminMatch.CannotLinkReason!, StringComparison.OrdinalIgnoreCase);
        Assert.True(adminMatch.ReadyToSignIn);

        var mamanMatch = Assert.Single(matchesOnlyAdmin, m => m.JellyfinUsername == "maman");
        Assert.True(mamanMatch.CanLink);
        Assert.False(mamanMatch.ReadyToSignIn);
        Assert.Contains(mamanMatch.Warnings, w => w.Contains("jellyfin-user", StringComparison.Ordinal));

        // Case 2: another enabled local admin exists -> francois has CanLink=true.
        var (matchesWithBreakGlass, _) = await KeycloakSyncAdminController.FindSuggestedMatchesAsync(
            new[] { francois },
            links,
            reader.Object,
            (sub, _) => Task.FromResult(evals[sub]),
            _ => true,
            _paths.PluginConfigurationsPath,
            Plugin.Config,
            CancellationToken.None);

        Assert.True(Assert.Single(matchesWithBreakGlass).CanLink);
    }

    // ------------------------------------------------------------------ smoke test

    [Fact]
    public void SmokeGuardStep_OnlyADefiniteRefusalWithReasonsCountsAsProof()
    {
        Assert.Equal(true, SmokeTestService.ClassifyGuardRefusal(new GuardEvaluation { Eligible = false, Blockers = { "SERVICE_ACCOUNT" } }).Proven);
        Assert.Equal(false, SmokeTestService.ClassifyGuardRefusal(new GuardEvaluation { Eligible = true }).Proven);
        Assert.Null(SmokeTestService.ClassifyGuardRefusal(new GuardEvaluation { Eligible = false, Indeterminate = true, Blockers = { "user lookup failed: Error" } }).Proven);
        Assert.Null(SmokeTestService.ClassifyGuardRefusal(new GuardEvaluation { Eligible = false }).Proven);
    }

    // ------------------------------------------------------------------ admin-events gap

    [Theory]
    [InlineData(48, null, 48L * 3600 * 1000)]
    [InlineData(48, 0L, 48L * 3600 * 1000)]
    [InlineData(48, 3600L, 3600L * 1000 - 60_000)]
    [InlineData(1, 30L * 24 * 3600, 3600L * 1000)]
    [InlineData(48, 30L, 60_000L)]
    public void AdminEventsGap_IsShortenedToTheRealmsOwnRetention(int configuredHours, long? realmSeconds, long expectedMs)
    {
        Assert.Equal(expectedMs, AdminEventsPollingHostedService.EffectiveMaxGapMs(configuredHours, realmSeconds));
    }

    [Fact]
    public void RealmMetadata_ReadsAdminEventsExpiration_FromAttributesOrTopLevel()
    {
        Assert.Equal(7200L, new KeycloakRealm { Attributes = new Dictionary<string, string> { ["adminEventsExpiration"] = "7200" } }.AdminEventsExpirationSeconds);
        Assert.Equal(900L, new KeycloakRealm { AdminEventsExpiration = 900 }.AdminEventsExpirationSeconds);
        Assert.Null(new KeycloakRealm { Attributes = new Dictionary<string, string> { ["adminEventsExpiration"] = "junk" } }.AdminEventsExpirationSeconds);
        Assert.Null(new KeycloakRealm().AdminEventsExpirationSeconds);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }

    private static int Count(StubHttpMessageHandler handler, string pathSuffix)
        => handler.Requests.Count(r => r.Uri.AbsolutePath.EndsWith(pathSuffix, StringComparison.Ordinal));

    private void Configure(Action<PluginConfiguration>? extra = null) => _pluginFixture.Configure(c =>
    {
        c.KeycloakPublicUrl = "https://auth.example.com";
        c.Realm = "media";
        c.AuthClientId = "jellyfin-auth";
        c.BridgeClientId = "jellyfin-bridge";
        c.ManagedGroupName = "jellyfin-managed";
        c.JellyfinUserRole = "jellyfin-user";
        extra?.Invoke(c);
    });

    private (StandardKeycloakAdminClient Standard, StubHttpMessageHandler Handler, KeycloakClientRouter Router) BuildStock(Func<RecordedHttpRequest, HttpResponseMessage?> admin)
    {
        var (standard, handler, router, _) = BuildStockWithTokens(admin);
        return (standard, handler, router);
    }

    private (StandardKeycloakAdminClient Standard, StubHttpMessageHandler Handler, KeycloakClientRouter Router, KeycloakTokenService Tokens) BuildStockWithTokens(Func<RecordedHttpRequest, HttpResponseMessage?> admin)
    {
        var bridgeJwt = JwtTestHelper.BuildUnsignedToken("RS256", new JsonObject
        {
            ["resource_access"] = new JsonObject
            {
                ["realm-management"] = new JsonObject { ["roles"] = new JsonArray("view-users", "query-users", "query-groups", "query-clients", "view-clients", "view-events") }
            }
        }, "sig");

        var handler = new StubHttpMessageHandler(req =>
        {
            if (admin(req) is { } custom)
            {
                return custom;
            }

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
                return StubHttpMessageHandler.Json(new { access_token = bridgeJwt, expires_in = 300 });
            }

            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[]
                {
                    new KeycloakClient { Id = "cid-rm", ClientId = "realm-management", ServiceAccountsEnabled = false },
                    new KeycloakClient { Id = "cid-app", ClientId = "app", ServiceAccountsEnabled = true }
                });
            }

            if (path.EndsWith("/clients/cid-app/service-account-user", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sa-app", Username = "service-account-app" });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-alice", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true });
            }

            if (path.EndsWith("/users/sub-alice/groups", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
            }

            if (path.Contains("/users/sub-alice/role-mappings/", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(path.EndsWith("/realm/composite", StringComparison.Ordinal) ? new[] { new KeycloakRole { Id = "r1", Name = "jellyfin-user" } } : Array.Empty<KeycloakRole>());
            }

            if (path.Contains("/admin/realms/media/roles/", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }

            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal) || path.EndsWith("/admin/realms/media/groups", StringComparison.Ordinal) || path.EndsWith("/admin/realms/media/users", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(Array.Empty<object>());
            }

            return StubHttpMessageHandler.Json(new { error = "Not handled" }, HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name switch
        {
            "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" => "bridge-sec",
            "JELLYFIN_KEYCLOAK_AUTH_SECRET" => "auth-sec",
            _ => null
        });
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guard = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guard, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        return (standard, handler, router, tokens);
    }
}
