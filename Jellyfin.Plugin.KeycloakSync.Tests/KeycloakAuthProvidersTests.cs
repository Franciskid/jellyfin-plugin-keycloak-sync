using System.Net;
using System.Text.Json.Nodes;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Library;
using MediaBrowser.Model.Users;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

[Collection("PluginConfig")]
public sealed class KeycloakAuthProvidersTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();
    private readonly JwtTestHelper _jwt = new();

    public KeycloakAuthProvidersTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        ConfigureDefault();
    }

    private void ConfigureDefault(Action<PluginConfiguration>? extra = null)
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.AuthClientId = "jellyfin-auth";
            c.BridgeClientId = "jellyfin-bridge";
            c.JellyfinUserRole = "jellyfin-user";
            c.AllowJitUserCreation = false;
            c.OutboundMode = OutboundMutationMode.Disabled;
            extra?.Invoke(c);
        });
    }

    [Fact]
    public async Task Authenticate_UnlinkedOrLocalAdminRefusedWithZeroCalls_LinkedAdminSignsIn_AndChangePasswordAlwaysRefused()
    {
        var localAdmin = UserFactory.Create("local-admin", keycloakProvider: false, isAdmin: true);
        var linkedAdmin = UserFactory.Create("francois", keycloakProvider: true, isAdmin: true);
        var (provider, handler, links, users) = BuildProvider(onToken: () =>
        {
            var token = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "sub-francois", username: "francois", realmRoles: new[] { "jellyfin-user" }));
            return StubHttpMessageHandler.Json(new { access_token = token, refresh_token = "rt-admin" });
        });
        users.Setup(u => u.GetUserById(localAdmin.Id)).Returns(localAdmin);
        users.Setup(u => u.GetUserById(linkedAdmin.Id)).Returns(linkedAdmin);
        await links.AddAsync(new LinkRecord { JellyfinUserId = linkedAdmin.Id, KeycloakSub = "sub-francois", KeycloakUsername = "francois" }, CancellationToken.None);

        // Local/unlinked admin: refused locally with ZERO HTTP calls.
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("local-admin", "secret", localAdmin));
        // ChangePassword on ANY admin (even linked): always refused with ZERO HTTP calls.
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(localAdmin, "newpass"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(linkedAdmin, "newpass"));
        Assert.Equal(0, handler.RequestCount);

        // Explicitly linked admin on the Keycloak provider: allowed to sign in via Keycloak (session revoked).
        var result = await provider.Authenticate("francois", "secret", linkedAdmin);
        Assert.Equal("francois", result.Username);
        Assert.Contains(handler.Requests, r => r.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Authenticate_RefusesUnlinkedExistingUser_AndBlocksJitAccountTakeover()
    {
        var existingLocal = UserFactory.Create("alice", keycloakProvider: false);
        var existingOnKcProviderButUnlinked = UserFactory.Create("bob", keycloakProvider: true);

        var (provider, handler, _, users) = BuildProvider(onToken: () =>
        {
            var token = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "kc-alice", username: "alice", realmRoles: new[] { "jellyfin-user" }));
            return StubHttpMessageHandler.Json(new { access_token = token, refresh_token = "rt-takeover" });
        });

        users.Setup(u => u.GetUserByName("alice")).Returns(existingLocal);

        // 1. Resolved user not in LinkStore -> refused locally with ZERO HTTP calls
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("bob", "pw", existingOnKcProviderButUnlinked));
        Assert.Equal(0, handler.RequestCount);

        // 2. Even with JIT enabled, a Keycloak user whose preferred_username matches an EXISTING unlinked Jellyfin user MUST be refused!
        ConfigureDefault(c => c.AllowJitUserCreation = true);
        var ex = await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("alice", "pw", null));
        Assert.Contains("already exists", ex.Message, StringComparison.OrdinalIgnoreCase);

        // And the ROPC refresh token was still revoked via /logout!
        Assert.Contains(handler.Requests, r => r.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Authenticate_RefusesLinkedUserNotOnKeycloakProvider_WithZeroHttpCalls()
    {
        var localUser = UserFactory.Create("local-alice", keycloakProvider: false);
        var (provider, handler, links, users) = BuildProvider();
        users.Setup(u => u.GetUserById(localUser.Id)).Returns(localUser);
        await links.AddAsync(new LinkRecord { JellyfinUserId = localUser.Id, KeycloakSub = "sub-local", KeycloakUsername = "kc-local" }, CancellationToken.None);

        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("kc-local", "pw", null));

        Assert.Equal(0, handler.RequestCount);
    }

    [Fact]
    public async Task Authenticate_ResolvedUserOnAnotherProvider_IsRefusedWithZeroHttpCalls()
    {
        var localUser = UserFactory.Create("local-carol", keycloakProvider: false);
        var (provider, handler, links, users) = BuildProvider();
        users.Setup(u => u.GetUserById(localUser.Id)).Returns(localUser);
        await links.AddAsync(new LinkRecord { JellyfinUserId = localUser.Id, KeycloakSub = "sub-carol", KeycloakUsername = "local-carol" }, CancellationToken.None);

        // Jellyfin resolved the user itself, but it is not on the Keycloak provider: never validate it against Keycloak.
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("local-carol", "pw", localUser));
        Assert.Equal(0, handler.RequestCount);
    }

    [Fact]
    public async Task Authenticate_AliasLogin_IsRefusedByDefault_AndAllowedOnlyWhenEnabled()
    {
        var alice = UserFactory.Create("jf-alice", keycloakProvider: true);
        var (provider, handler, links, users) = BuildProvider(onToken: () =>
        {
            var token = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "sub-alice", username: "kc-alice", realmRoles: new[] { "jellyfin-user" }));
            return StubHttpMessageHandler.Json(new { access_token = token, refresh_token = "rt-alias" });
        });
        users.Setup(u => u.GetUserById(alice.Id)).Returns(alice);
        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "kc-alice", KeycloakEmail = "alice@example.com" }, CancellationToken.None);

        // Default: Jellyfin did not resolve "kc-alice" and alias resolution is off -> refused, zero HTTP calls.
        Assert.False(Plugin.Config.AllowUnresolvedAliasLogin);
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("kc-alice", "good-pass", null));
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("alice@example.com", "good-pass", null));
        Assert.Equal(0, handler.RequestCount);

        // Opt-in: the alias resolves to the linked user, who signs in under the Jellyfin username.
        ConfigureDefault(c => c.AllowUnresolvedAliasLogin = true);
        var result = await provider.Authenticate("kc-alice", "good-pass", null);
        Assert.Equal("jf-alice", result.Username);
    }

    [Fact]
    public async Task Authenticate_UnknownUsernameFailsFast_WithZeroHttpCalls_WhenJitIsOff()
    {
        ConfigureDefault(c => c.AllowJitUserCreation = false);
        var (provider, handler, _, _) = BuildProvider();

        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("does-not-exist", "pw", null));

        Assert.Equal(0, handler.RequestCount);
    }

    [Fact]
    public async Task Authenticate_ValidRopc_ValidatesJwtAndCallsLogout_EvenOnRoleFailure()
    {
        var alice = UserFactory.Create("jf-alice", keycloakProvider: true);
        var roles = new[] { "jellyfin-user" };

        var (provider, handler, links, _) = BuildProvider(onToken: () =>
        {
            var token = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "sub-alice", username: "kc-alice", realmRoles: roles));
            return StubHttpMessageHandler.Json(new { access_token = token, refresh_token = "rt-session-1" });
        });

        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "kc-alice" }, CancellationToken.None);

        // Happy path: returns Jellyfin username and revokes refresh token via /logout
        var result = await provider.Authenticate("jf-alice", "good-pass", alice);
        Assert.Equal("jf-alice", result.Username);

        var logoutReq = Assert.Single(handler.Requests, r => r.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal));
        Assert.Contains("refresh_token=rt-session-1", logoutReq.Body!, StringComparison.Ordinal);

        // Role missing: Authenticate throws, AND /logout is STILL called (finally block)
        roles = Array.Empty<string>();
        await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("jf-alice", "good-pass", alice));
        Assert.Equal(2, handler.Requests.Count(r => r.Uri.AbsolutePath.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task ChangePassword_BlankPasswordRefusedOutsideWindow_AndAcceptedAsNoOpInsideWindow()
    {
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (provider, handler, links, _) = BuildProvider();
        var now = _time.GetUtcNow().UtcDateTime;

        await links.AddAsync(new LinkRecord
        {
            JellyfinUserId = alice.Id,
            KeycloakSub = "sub-alice",
            KeycloakUsername = "alice",
            InitialPasswordDeadlineUtc = now.AddSeconds(60)
        }, CancellationToken.None);

        // Inside initial window: blank ChangePassword("") / ResetPassword("") is a no-op with zero HTTP calls
        await provider.ChangePassword(alice, "");
        Assert.Equal(0, handler.RequestCount);
        // Window is NOT consumed by the blank no-op!
        Assert.True(links.IsInitialPasswordWindowOpen(alice.Id, now.AddSeconds(5)));

        // Advance past initial window: blank ChangePassword("") is now REFUSED
        _time.Advance(TimeSpan.FromSeconds(61));
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(alice, ""));
        Assert.Contains("Blank passwords are refused", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, handler.RequestCount);
    }

    [Fact]
    public async Task ChangePassword_NonBlankInsideInitialWindow_PushesOnceAndConsumesWindow()
    {
        ConfigureDefault(c =>
        {
            c.OutboundMode = OutboundMutationMode.DedicatedRealm;
            c.AcknowledgeDedicatedRealm = true;
        });

        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (provider, handler, links, _) = BuildProvider(enableMediaOnlyReadEndpoints: true);
        var now = _time.GetUtcNow().UtcDateTime;

        await links.AddAsync(new LinkRecord
        {
            JellyfinUserId = alice.Id,
            KeycloakSub = "sub-alice",
            KeycloakUsername = "alice",
            AllowPasswordSyncToKeycloak = false,
            InitialPasswordDeadlineUtc = now.AddSeconds(60)
        }, CancellationToken.None);

        // First non-blank password inside window succeeds and calls reset-password
        await provider.ChangePassword(alice, "InitialStrongPass!1");
        Assert.Contains(handler.Requests, r => r.Method == HttpMethod.Put && r.Uri.AbsolutePath.EndsWith("/users/sub-alice/reset-password", StringComparison.Ordinal));

        // Window is single-use: second non-blank change is refused because AllowPasswordSyncToKeycloak is false
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(alice, "SecondPass!2"));
    }

    [Theory]
    [InlineData(OutboundMutationMode.FineGrainedV2)]
    [InlineData(OutboundMutationMode.ManageUsersInterlockOnly)]
    public async Task SharedRealmStockModes_AreRefused_EvenWithTheInterlockAcknowledgement(OutboundMutationMode mode)
    {
        ConfigureDefault(c =>
        {
            c.OutboundMode = mode;
            c.AcknowledgeInterlockOnly = true;
        });
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (provider, handler, links, _) = BuildProvider(enableMediaOnlyReadEndpoints: true);
        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", AllowPasswordSyncToKeycloak = true }, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(alice, "NewStrongPass!1"));
        Assert.Contains("Guard SPI", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(handler.Requests, r => r.Method == HttpMethod.Put);
    }

    [Fact]
    public async Task DedicatedRealm_AcknowledgementAlone_DoesNotUnlockWrites_WhenTheRealmIsShared()
    {
        ConfigureDefault(c =>
        {
            c.OutboundMode = OutboundMutationMode.DedicatedRealm;
            c.AcknowledgeDedicatedRealm = true;
        });
        var alice = UserFactory.Create("alice", keycloakProvider: true);

        // 5 human users in the realm, only 1 in the managed group: shared realm, refused.
        var (provider, handler, links, _) = BuildProvider(enableMediaOnlyReadEndpoints: true, realmUserCount: 5);
        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", AllowPasswordSyncToKeycloak = true }, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(alice, "NewStrongPass!1"));
        Assert.Contains("not verified", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(handler.Requests, r => r.Method == HttpMethod.Put);
    }

    [Fact]
    public async Task ChangePassword_LocalGatesFail_BeforeAnyKeycloakCall()
    {
        ConfigureDefault(c => c.OutboundMode = OutboundMutationMode.DedicatedRealm);
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (provider, handler, links, _) = BuildProvider(enableMediaOnlyReadEndpoints: true);
        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", AllowPasswordSyncToKeycloak = false }, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.ChangePassword(alice, "NewStrongPass!1"));
        Assert.Contains("Password sync to Keycloak is off", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, handler.RequestCount);

        // The local gates are the shared AccessGates the Dry-Run simulator renders.
        var gate = AccessGates.FirstFailure(AccessGates.PasswordSyncLocal(alice, links.GetByJellyfinUserId(alice.Id), initialWindowOpen: false));
        Assert.Equal(AccessGates.PasswordSwitchGate, gate?.Gate);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(403)]
    public async Task Authenticate_IndeterminateIdentityLookup_FailsClosed_WithoutSendingThePassword(int status)
    {
        var alice = UserFactory.Create("jf-alice", keycloakProvider: true);
        var tokenCalls = 0;
        var (provider, handler, links, _) = BuildProvider(
            onToken: () =>
            {
                tokenCalls++;
                return StubHttpMessageHandler.Json(new { error = "invalid_grant" }, HttpStatusCode.Unauthorized);
            },
            onLookupAlice: () => new HttpResponseMessage((HttpStatusCode)status));
        await links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "stale-cached-name" }, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<AuthenticationException>(() => provider.Authenticate("jf-alice", "pw", alice));
        Assert.Contains("unavailable", ex.Message, StringComparison.OrdinalIgnoreCase);

        // No ROPC with the stale cached username: the password never left Jellyfin.
        Assert.Equal(0, tokenCalls);
        Assert.DoesNotContain(handler.Requests, r => r.Body?.Contains("stale-cached-name", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task KeycloakPasswordResetProvider_NeverMutatesCredentialsOrCallsChangePassword()
    {
        var audit = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);
        var resetProvider = new KeycloakPasswordResetProvider(audit);
        var alice = UserFactory.Create("alice", keycloakProvider: true);

        // Structurally verify it holds NO dependency on IUserManager or IAuthenticationProvider
        var ctorParamTypes = typeof(KeycloakPasswordResetProvider).GetConstructors()
            .SelectMany(c => c.GetParameters())
            .Select(p => p.ParameterType)
            .ToList();
        Assert.DoesNotContain(typeof(IUserManager), ctorParamTypes);
        Assert.DoesNotContain(typeof(IAuthenticationProvider), ctorParamTypes);
        Assert.DoesNotContain(typeof(KeycloakAuthenticationProvider), ctorParamTypes);

        var started = await resetProvider.StartForgotPasswordProcess(alice, "alice", isInNetwork: true);
        Assert.Equal(ForgotPasswordAction.PinCode, started.Action);
        Assert.Contains("https://auth.example.com/realms/media/account/", started.PinFile!, StringComparison.Ordinal);

        // RedeemPasswordResetPin ALWAYS returns Success = false with empty UsersReset
        var redeem = await resetProvider.RedeemPasswordResetPin("123456");
        Assert.False(redeem.Success);
        Assert.Empty(redeem.UsersReset);
    }

    private (KeycloakAuthenticationProvider Provider, StubHttpMessageHandler Handler, LinkStore Links, Mock<IUserManager> Users) BuildProvider(
        Func<HttpResponseMessage>? onToken = null,
        bool enableMediaOnlyReadEndpoints = false,
        int realmUserCount = 1,
        Func<HttpResponseMessage>? onLookupAlice = null)
    {
        var jwks = _jwt.BuildJwksJson();
        var bridgeJwt = JwtTestHelper.BuildUnsignedToken("RS256", new JsonObject
        {
            ["resource_access"] = new JsonObject
            {
                ["realm-management"] = new JsonObject
                {
                    ["roles"] = new JsonArray("view-users", "query-users", "query-groups", "query-clients", "view-clients")
                }
            }
        }, "sig");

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

            if (path.EndsWith("/protocol/openid-connect/certs", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Raw(jwks);
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                if (req.Body?.Contains("grant_type=client_credentials", StringComparison.Ordinal) == true)
                {
                    return StubHttpMessageHandler.Json(new { access_token = bridgeJwt, expires_in = 300 });
                }

                return onToken?.Invoke() ?? StubHttpMessageHandler.Json(new { error = "invalid_grant" }, HttpStatusCode.Unauthorized);
            }

            if (path.EndsWith("/protocol/openid-connect/logout", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            if (path.EndsWith("/admin/realms/media/users/sub-alice", StringComparison.Ordinal))
            {
                return onLookupAlice?.Invoke() ?? StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-alice", Username = "kc-alice", Enabled = true });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-francois", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-francois", Username = "francois", Enabled = true });
            }

            if (enableMediaOnlyReadEndpoints)
            {
                // Dedicated-realm verification: /users/count (already excludes service accounts) vs managed-group members.
                if (path.EndsWith("/admin/realms/media/users/count", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Raw(realmUserCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }

                if (path.EndsWith("/admin/realms/media/groups", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
                }

                if (path.EndsWith("/admin/realms/media/groups/g1/members", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakUser { Id = "sub-alice", Username = "kc-alice", Enabled = true } });
                }

                if (path.EndsWith("/admin/realms/media/users/sub-alice/groups", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
                }

                if (path.EndsWith("/admin/realms/media/users/sub-alice/role-mappings/realm/composite", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakRole { Id = "r1", Name = "jellyfin-user" } });
                }

                if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakClient { Id = "cid-rm", ClientId = "realm-management", Enabled = true, ServiceAccountsEnabled = false } });
                }

                if (path.EndsWith("/admin/realms/media/users/sub-alice/role-mappings/clients/cid-rm/composite", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(Array.Empty<KeycloakRole>());
                }

                if (path.Contains("/admin/realms/media/roles/", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.Forbidden);
                }

                if (req.Method == HttpMethod.Put && path.EndsWith("/admin/realms/media/users/sub-alice/reset-password", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                }
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name switch
        {
            "JELLYFIN_KEYCLOAK_AUTH_SECRET" => "auth-sec",
            "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" => "bridge-sec",
            _ => null
        });
        var links = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        var audit = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var validator = new JwksJwtValidator(discovery, _time, NullLogger<JwksJwtValidator>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        var guard = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
        var rateLimiter = new AuthRateLimiter(_time);
        var queue = new BackgroundWorkQueue(NullLogger<BackgroundWorkQueue>.Instance);

        var users = new Mock<IUserManager>();
        var services = new ServiceCollection()
            .AddSingleton(users.Object)
            .BuildServiceProvider();

        var provider = new KeycloakAuthenticationProvider(
            services,
            links,
            tokens,
            validator,
            discovery,
            router,
            guard,
            rateLimiter,
            queue,
            audit,
            _time,
            NullLogger<KeycloakAuthenticationProvider>.Instance);

        return (provider, handler, links, users);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
        _jwt.Dispose();
    }
}
