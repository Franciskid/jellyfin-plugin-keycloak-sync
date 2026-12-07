using System.Net;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class KeycloakClassificationTests
{
    [Theory]
    [InlineData("""{"error":"User not found"}""", KeycloakLookupStatus.UserNotFound)]
    [InlineData("""{"error":"User not found."}""", KeycloakLookupStatus.UserNotFound)]
    [InlineData("""{"error":"user not found"}""", KeycloakLookupStatus.UserNotFound)]
    [InlineData("""{"errorMessage":"User not found"}""", KeycloakLookupStatus.UserNotFound)]
    [InlineData("""{"error_description":"User not found"}""", KeycloakLookupStatus.UserNotFound)]
    [InlineData("""{"error":"Realm not found"}""", KeycloakLookupStatus.OtherNotFound)]
    [InlineData("""{"error":"Realm not found."}""", KeycloakLookupStatus.OtherNotFound)]
    [InlineData("""{"error":"HTTP 404 Not Found"}""", KeycloakLookupStatus.OtherNotFound)]
    [InlineData("<html><body><h1>404 Not Found</h1></body></html>", KeycloakLookupStatus.OtherNotFound)]
    [InlineData("{}", KeycloakLookupStatus.OtherNotFound)]
    [InlineData("", KeycloakLookupStatus.OtherNotFound)]
    [InlineData(null, KeycloakLookupStatus.OtherNotFound)]
    public void ClassifyNotFound_OnlyClassifiesExactUserNotFoundJson(string? body, KeycloakLookupStatus expected)
    {
        Assert.Equal(expected, StandardKeycloakAdminClient.ClassifyNotFound(body));
    }

    [Theory]
    [InlineData("USER", "users/sub-1", AdminEventScope.User, "sub-1")]
    [InlineData("USER", "users/sub-1/reset-password", AdminEventScope.User, "sub-1")]
    [InlineData("REALM_ROLE_MAPPING", "users/sub-2/role-mappings/realm", AdminEventScope.User, "sub-2")]
    [InlineData("CLIENT_ROLE_MAPPING", "users/sub-3/role-mappings/clients/cid-1", AdminEventScope.User, "sub-3")]
    [InlineData("GROUP_MEMBERSHIP", "users/sub-4/groups/gid-1", AdminEventScope.User, "sub-4")]
    [InlineData("GROUP", "groups/gid-1", AdminEventScope.Structural, null)]
    [InlineData("REALM_ROLE", "roles/jellyfin-user", AdminEventScope.Structural, null)]
    [InlineData("CLIENT_ROLE", "clients/cid-1/roles/editor", AdminEventScope.Structural, null)]
    [InlineData("REALM", "", AdminEventScope.Structural, null)]
    [InlineData("REALM_ROLE_MAPPING", "groups/gid-1/role-mappings/realm", AdminEventScope.Structural, null)]
    [InlineData("CLIENT_ROLE_MAPPING", "groups/gid-1/role-mappings/clients/cid-1", AdminEventScope.Structural, null)]
    [InlineData("CLIENT", "clients/cid-1", AdminEventScope.Ignore, null)]
    [InlineData("AUTH_FLOW", "authentication/flows/browser", AdminEventScope.Ignore, null)]
    [InlineData("USER", "", AdminEventScope.Ignore, null)]
    public void AdminEventsClassify_DistinguishesSingleUserStructuralAndIgnoredEvents(
        string resourceType,
        string resourcePath,
        AdminEventScope expectedScope,
        string? expectedSub)
    {
        var evt = new KeycloakAdminEvent
        {
            Id = "evt-1",
            ResourceType = resourceType,
            ResourcePath = resourcePath
        };

        var scope = AdminEventsPollingHostedService.Classify(evt, out var sub);

        Assert.Equal(expectedScope, scope);
        Assert.Equal(expectedSub, sub);
    }

    [Fact]
    public void OidcDiscovery_ExpectedIssuer_AndOriginRewriting()
    {
        // Derived ExpectedIssuer
        var derived = new PluginConfiguration
        {
            KeycloakPublicUrl = "https://auth.example.com/",
            Realm = "media"
        };
        Assert.Equal("https://auth.example.com/realms/media", OidcDiscoveryService.ExpectedIssuer(derived));

        // Explicit KeycloakPublicIssuer wins and strips trailing slash
        var explicitIss = new PluginConfiguration
        {
            KeycloakPublicUrl = "https://auth.example.com",
            KeycloakPublicIssuer = "https://sso.custom.example.com/realms/media/",
            Realm = "media"
        };
        Assert.Equal("https://sso.custom.example.com/realms/media", OidcDiscoveryService.ExpectedIssuer(explicitIss));

        // Blank config yields empty issuer
        Assert.Equal(string.Empty, OidcDiscoveryService.ExpectedIssuer(new PluginConfiguration()));

        // BackChannelBase prefers internal URL
        var withInternal = new PluginConfiguration
        {
            KeycloakPublicUrl = "https://auth.example.com/",
            KeycloakInternalUrl = "http://keycloak:8080/"
        };
        Assert.Equal("http://keycloak:8080", OidcDiscoveryService.BackChannelBase(withInternal));
        Assert.Equal("https://auth.example.com", OidcDiscoveryService.BackChannelBase(derived));

        // RewriteToBackChannel swaps matching public prefix (including sub-path)
        Assert.Equal(
            "http://keycloak:8080/realms/media/protocol/openid-connect/token",
            OidcDiscoveryService.RewriteToBackChannel(
                "https://auth.example.com/kc/realms/media/protocol/openid-connect/token",
                "https://auth.example.com/kc",
                "http://keycloak:8080"));

        // RewriteToBackChannel swaps origin when advertised host differs from publicBase
        Assert.Equal(
            "http://keycloak:8080/realms/media/protocol/openid-connect/certs",
            OidcDiscoveryService.RewriteToBackChannel(
                "https://other.example.com/realms/media/protocol/openid-connect/certs",
                "https://auth.example.com",
                "http://keycloak:8080"));

        // Blank internal base leaves advertised URL untouched
        Assert.Equal(
            "https://auth.example.com/realms/media/protocol/openid-connect/token",
            OidcDiscoveryService.RewriteToBackChannel(
                "https://auth.example.com/realms/media/protocol/openid-connect/token",
                "https://auth.example.com",
                ""));
    }
}

[Collection("PluginConfig")]
public sealed class OidcDiscoveryAndLookupIntegrationTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();

    public OidcDiscoveryAndLookupIntegrationTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
    }

    [Fact]
    public async Task OidcDiscovery_RewritesEndpointsToInternalOrigin_AndEnforcesIssuerMatch()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.KeycloakInternalUrl = "http://keycloak:8080";
            c.Realm = "media";
        });

        var advertisedIssuer = "https://auth.example.com/realms/media";
        var handler = new StubHttpMessageHandler(_ => StubHttpMessageHandler.Json(new
        {
            issuer = advertisedIssuer,
            token_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/token",
            jwks_uri = "https://auth.example.com/realms/media/protocol/openid-connect/certs",
            end_session_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/logout"
        }));

        var discovery = new OidcDiscoveryService(new SingleClientFactory(handler), _time, NullLogger<OidcDiscoveryService>.Instance);

        var endpoints = await discovery.GetTrustedAsync(CancellationToken.None);
        Assert.True(endpoints.RewrittenToInternal);
        Assert.True(endpoints.IssuerMatches);
        Assert.Equal("http://keycloak:8080/realms/media/.well-known/openid-configuration", endpoints.DiscoveryUrl);
        Assert.Equal("https://auth.example.com/realms/media", endpoints.ExpectedIssuer);
        Assert.Equal("http://keycloak:8080/realms/media/protocol/openid-connect/token", endpoints.TokenEndpoint);
        Assert.Equal("http://keycloak:8080/realms/media/protocol/openid-connect/certs", endpoints.JwksUri);
        Assert.Equal("http://keycloak:8080/realms/media/protocol/openid-connect/logout", endpoints.EndSessionEndpoint);
        Assert.Equal("http://keycloak:8080/admin/realms/media", endpoints.AdminRealmBaseUrl);

        // Issuer mismatch must be rejected by GetTrustedAsync
        advertisedIssuer = "http://keycloak:8080/realms/media";
        discovery.Invalidate();
        await Assert.ThrowsAsync<OidcConfigurationException>(() => discovery.GetTrustedAsync(CancellationToken.None));
    }

    [Fact]
    public async Task StandardAdminClient_LookupUserAsync_Classifies200_404User_404Realm_404Html_And500()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
        });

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
                return StubHttpMessageHandler.Json(new { access_token = "a.b.c", expires_in = 300 });
            }

            if (path.EndsWith("/users/found", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "found", Username = "alice", Enabled = true });
            }

            if (path.EndsWith("/users/deleted", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Raw("""{"error":"User not found"}""", HttpStatusCode.NotFound);
            }

            if (path.EndsWith("/users/bad-realm", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Raw("""{"error":"Realm not found"}""", HttpStatusCode.NotFound);
            }

            if (path.EndsWith("/users/html-404", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Raw("<html>404</html>", HttpStatusCode.NotFound, "text/html");
            }

            return StubHttpMessageHandler.Raw("Internal Server Error", HttpStatusCode.InternalServerError, "text/plain");
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var client = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);

        var found = await client.LookupUserAsync("found", CancellationToken.None);
        Assert.Equal(KeycloakLookupStatus.Found, found.Status);
        Assert.Equal("alice", found.User!.Username);

        Assert.Equal(KeycloakLookupStatus.UserNotFound, (await client.LookupUserAsync("deleted", CancellationToken.None)).Status);
        Assert.Equal(KeycloakLookupStatus.OtherNotFound, (await client.LookupUserAsync("bad-realm", CancellationToken.None)).Status);
        Assert.Equal(KeycloakLookupStatus.OtherNotFound, (await client.LookupUserAsync("html-404", CancellationToken.None)).Status);
        Assert.Equal(KeycloakLookupStatus.Error, (await client.LookupUserAsync("server-500", CancellationToken.None)).Status);
    }

    [Fact]
    public async Task BridgeTokenInfo_ExtractsSubjectClaim_ForLeastPrivilegeGuardSmokeTest()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
        });

        var header = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("""{"alg":"RS256","typ":"JWT"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var payload = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("""{"sub":"sa-bridge-uuid-123","realm_access":{"roles":["default-roles-media"]}}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var jwt = $"{header}.{payload}.sig";

        var handler = new StubHttpMessageHandler(req =>
        {
            if (req.Uri.AbsolutePath.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new
                {
                    issuer = "https://auth.example.com/realms/media",
                    token_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/token",
                    jwks_uri = "https://auth.example.com/realms/media/protocol/openid-connect/certs",
                    end_session_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/logout"
                });
            }

            return StubHttpMessageHandler.Json(new { access_token = jwt, expires_in = 300 });
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);

        var info = await tokens.GetBridgeTokenInfoAsync(true, CancellationToken.None);
        Assert.Equal("sa-bridge-uuid-123", info.Subject);
        Assert.Contains("default-roles-media", info.RealmRoles);
        Assert.Empty(info.RealmManagementRoles);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
