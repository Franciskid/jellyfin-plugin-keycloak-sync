using System.Net;
using System.Text.Json;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class MutationGuardEvaluatorDecideTests
{
    private static PluginConfiguration Config() => new()
    {
        Realm = "media",
        ManagedGroupName = "jellyfin-managed",
        AllowedMediaGroups = new[] { "jellyfin-managed" },
        JellyfinUserRole = "jellyfin-user",
        SeerrUserRole = "seerr-user"
    };

    private static HashSet<string> StockBaseline() => new(MutationGuardEvaluator.StockBaseline, StringComparer.Ordinal);

    private static GuardEvaluation BaseMediaUser() => new()
    {
        Sub = "sub-1",
        Exists = true,
        User = new KeycloakUser { Id = "sub-1", Username = "alice", Enabled = true },
        Groups = new List<string> { "/jellyfin-managed" },
        EffectiveRealmRoles = new List<string> { "jellyfin-user", "seerr-user", "default-roles-media", "offline_access", "uma_authorization" },
        EffectiveClientRoles = new List<string> { "account/view-profile", "account/manage-account", "account/manage-account-links" }
    };

    [Fact]
    public void CleanMediaOnlyUser_WithStockDefaultRoles_IsEligible()
    {
        var eval = BaseMediaUser();

        MutationGuardEvaluator.Decide(eval, Config(), StockBaseline());

        Assert.True(eval.Eligible, string.Join("; ", eval.Blockers));
        Assert.Empty(eval.Blockers);
        Assert.Empty(eval.RemainingRoles);
        Assert.True(eval.HasJellyfinRole);
        Assert.True(eval.HasSeerrRole);
    }

    [Fact]
    public void MissingManagedGroup_IsRefused()
    {
        var eval = BaseMediaUser();
        eval.Groups.Clear();

        MutationGuardEvaluator.Decide(eval, Config(), StockBaseline());

        Assert.False(eval.Eligible);
        Assert.Contains(eval.Blockers, b => b.Contains("/jellyfin-managed", StringComparison.Ordinal));
    }

    [Fact]
    public void NonMediaGroup_AndUnlistedSubgroup_AreRefused()
    {
        var eval1 = BaseMediaUser();
        eval1.Groups.Add("/staff");
        MutationGuardEvaluator.Decide(eval1, Config(), StockBaseline());
        Assert.False(eval1.Eligible);
        Assert.Contains(eval1.Blockers, b => b.Contains("/staff", StringComparison.Ordinal));

        var eval2 = BaseMediaUser();
        eval2.Groups.Add("/jellyfin-managed/admins");
        MutationGuardEvaluator.Decide(eval2, Config(), StockBaseline());
        Assert.False(eval2.Eligible);
        Assert.Contains(eval2.Blockers, b => b.Contains("/jellyfin-managed/admins", StringComparison.Ordinal));
    }

    [Fact]
    public void ExtraRealmRole_AndExtraClientRole_AreCaughtAndRefused()
    {
        var evalRealm = BaseMediaUser();
        evalRealm.EffectiveRealmRoles.Add("nextcloud-user");
        MutationGuardEvaluator.Decide(evalRealm, Config(), StockBaseline());
        Assert.False(evalRealm.Eligible);
        Assert.Contains("realm:nextcloud-user", evalRealm.RemainingRoles);

        var evalClient = BaseMediaUser();
        evalClient.EffectiveClientRoles.Add("grafana/editor");
        MutationGuardEvaluator.Decide(evalClient, Config(), StockBaseline());
        Assert.False(evalClient.Eligible);
        Assert.Contains("client:grafana/editor", evalClient.RemainingRoles);
    }

    [Fact]
    public void AdminUser_HoldingRealmAdminOrRealmManagementRoles_IsRefused()
    {
        var evalRealmAdmin = BaseMediaUser();
        evalRealmAdmin.EffectiveRealmRoles.Add("admin");
        MutationGuardEvaluator.Decide(evalRealmAdmin, Config(), StockBaseline());
        Assert.False(evalRealmAdmin.Eligible);
        Assert.Contains("realm:admin", evalRealmAdmin.RemainingRoles);

        var evalClientAdmin = BaseMediaUser();
        evalClientAdmin.EffectiveClientRoles.Add("realm-management/realm-admin");
        MutationGuardEvaluator.Decide(evalClientAdmin, Config(), StockBaseline());
        Assert.False(evalClientAdmin.Eligible);
        Assert.Contains("client:realm-management/realm-admin", evalClientAdmin.RemainingRoles);
    }

    [Theory]
    [InlineData("realm-management/view-users")]
    [InlineData("realm-management/manage-users")]
    [InlineData("realm-management/realm-admin")]
    public void RealmManagementClientRoles_AreNeverAllowed_EvenIfPresentInDefaultRolesBaseline(string dangerousClientRole)
    {
        var baseline = StockBaseline();
        baseline.Add("client:" + dangerousClientRole);

        var eval = BaseMediaUser();
        eval.EffectiveClientRoles.Add(dangerousClientRole);

        MutationGuardEvaluator.Decide(eval, Config(), baseline);

        Assert.False(eval.Eligible);
        Assert.Contains("client:" + dangerousClientRole, eval.RemainingRoles);
    }

    [Fact]
    public void AdminRealmRole_IsNeverAllowed_EvenIfPresentInDefaultRolesBaselineOrAllowedMediaRoles()
    {
        var baseline = StockBaseline();
        baseline.Add("realm:admin");

        var eval = BaseMediaUser();
        eval.EffectiveRealmRoles.Add("admin");

        var cfg = Config();
        cfg.AllowedMediaRoles = new[] { "admin" };

        MutationGuardEvaluator.Decide(eval, cfg, baseline);

        Assert.False(eval.Eligible);
        Assert.Contains("realm:admin", eval.RemainingRoles);
    }

    [Fact]
    public void Disabled_Federated_ServiceAccount_AndNullUsers_AreRefused()
    {
        var disabled = BaseMediaUser();
        disabled.User!.Enabled = false;
        MutationGuardEvaluator.Decide(disabled, Config(), StockBaseline());
        Assert.False(disabled.Eligible);
        Assert.Contains(disabled.Blockers, b => b.Contains("disabled", StringComparison.OrdinalIgnoreCase));

        var federated = BaseMediaUser();
        federated.User!.FederationLink = "ldap-provider-1";
        MutationGuardEvaluator.Decide(federated, Config(), StockBaseline());
        Assert.False(federated.Eligible);
        Assert.Contains(federated.Blockers, b => b.Contains("federated", StringComparison.OrdinalIgnoreCase));

        var serviceAccount = BaseMediaUser();
        serviceAccount.User!.ServiceAccountClientId = "jellyfin-bridge";
        MutationGuardEvaluator.Decide(serviceAccount, Config(), StockBaseline());
        Assert.False(serviceAccount.Eligible);
        Assert.Contains(serviceAccount.Blockers, b => b.Contains("service account", StringComparison.OrdinalIgnoreCase));

        var missing = new GuardEvaluation { Sub = "missing", User = null };
        MutationGuardEvaluator.Decide(missing, Config(), StockBaseline());
        Assert.False(missing.Eligible);
    }
}

[Collection("PluginConfig")]
public sealed class MutationGuardEvaluatorIntegrationTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();

    public MutationGuardEvaluatorIntegrationTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
    }

    [Fact]
    public async Task EvaluateAsync_ExpandsDefaultRolesAndCatchesCompositeInheritedRoles()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ManagedGroupName = "jellyfin-managed";
            c.AllowedMediaGroups = new[] { "jellyfin-managed" };
        });

        var bridgeJwt = JwtTestHelper.BuildUnsignedToken("RS256", new System.Text.Json.Nodes.JsonObject
        {
            ["resource_access"] = new System.Text.Json.Nodes.JsonObject
            {
                ["realm-management"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["roles"] = new System.Text.Json.Nodes.JsonArray("view-users", "query-users", "query-groups", "query-clients", "view-clients", "view-realm")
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

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new { access_token = bridgeJwt, expires_in = 300 });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-composite", Username = "bob", Enabled = true });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite/groups", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite/role-mappings/realm/composite", StringComparison.Ordinal))
            {
                // Composite-expanded realm roles include an inherited non-media role ("inherited-vpn")
                return StubHttpMessageHandler.Json(new[]
                {
                    new KeycloakRole { Id = "r1", Name = "jellyfin-user" },
                    new KeycloakRole { Id = "r2", Name = "default-roles-media", Composite = true },
                    new KeycloakRole { Id = "r3", Name = "offline_access" },
                    new KeycloakRole { Id = "r4", Name = "inherited-vpn" }
                });
            }

            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[]
                {
                    new KeycloakClient { Id = "cid-account", ClientId = "account", Enabled = true, ServiceAccountsEnabled = false },
                    new KeycloakClient { Id = "cid-app", ClientId = "nextcloud", Enabled = true, ServiceAccountsEnabled = false },
                    new KeycloakClient { Id = "cid-rm", ClientId = "realm-management", Enabled = true, ServiceAccountsEnabled = false }
                });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite/role-mappings/clients/cid-account/composite", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakRole { Id = "cr1", Name = "view-profile", ClientRole = true, ContainerId = "cid-account" } });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite/role-mappings/clients/cid-app/composite", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakRole { Id = "cr2", Name = "files-write", ClientRole = true, ContainerId = "cid-app" } });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-composite/role-mappings/clients/cid-rm/composite", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(Array.Empty<KeycloakRole>());
            }

            if (path.EndsWith("/admin/realms/media/roles/default-roles-media", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakRole { Id = "role-default", Name = "default-roles-media", Composite = true });
            }

            if (path.EndsWith("/admin/realms/media/roles-by-id/role-default/composites", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[]
                {
                    new KeycloakRole { Id = "r3", Name = "offline_access", ClientRole = false },
                    new KeycloakRole { Id = "cr1", Name = "view-profile", ClientRole = true, ContainerId = "cid-account" }
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "bridge-sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);

        var eval = await evaluator.EvaluateAsync("sub-composite", CancellationToken.None);

        Assert.True(eval.Exists);
        Assert.False(eval.Eligible);
        // default-roles-media composites (offline_access, account/view-profile) were subtracted cleanly
        Assert.DoesNotContain("realm:offline_access", eval.RemainingRoles);
        Assert.DoesNotContain("client:account/view-profile", eval.RemainingRoles);
        // composite-inherited realm and client roles were caught!
        Assert.Contains("realm:inherited-vpn", eval.RemainingRoles);
        Assert.Contains("client:nextcloud/files-write", eval.RemainingRoles);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}

[Collection("PluginConfig")]
public sealed class MutationGuardStockAuditCompletenessTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();

    public MutationGuardStockAuditCompletenessTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ManagedGroupName = "jellyfin-managed";
            c.AllowedMediaGroups = new[] { "jellyfin-managed" };
        });
    }

    private MutationGuardEvaluator Build(string[] bridgeRoles, KeycloakClient[] clients, Func<string, HttpResponseMessage?>? extra = null)
    {
        var bridgeJwt = JwtTestHelper.BuildUnsignedToken("RS256", new System.Text.Json.Nodes.JsonObject
        {
            ["resource_access"] = new System.Text.Json.Nodes.JsonObject
            {
                ["realm-management"] = new System.Text.Json.Nodes.JsonObject { ["roles"] = new System.Text.Json.Nodes.JsonArray(bridgeRoles.Select(r => (System.Text.Json.Nodes.JsonNode?)r).ToArray()) }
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
                    jwks_uri = "https://auth.example.com/realms/media/protocol/openid-connect/certs"
                });
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new { access_token = bridgeJwt, expires_in = 300 });
            }

            if (extra?.Invoke(path) is { } custom)
            {
                return custom;
            }

            if (path.EndsWith("/admin/realms/media/users/sub-1", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-1", Username = "alice", Enabled = true });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-1/groups", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
            }

            if (path.EndsWith("/admin/realms/media/users/sub-1/role-mappings/realm/composite", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new[] { new KeycloakRole { Id = "r1", Name = "jellyfin-user" } });
            }

            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(clients);
            }

            if (path.Contains("/role-mappings/clients/", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(Array.Empty<KeycloakRole>());
            }

            if (path.Contains("/admin/realms/media/roles/", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "bridge-sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        return new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
    }

    private static readonly KeycloakClient RealmManagement = new() { Id = "cid-rm", ClientId = "realm-management", Enabled = true, ServiceAccountsEnabled = false };

    [Fact]
    public async Task WithoutViewClients_TheAuditIsIncomplete_AndNeverEligible()
    {
        var evaluator = Build(new[] { "view-users", "query-users", "query-groups", "query-clients" }, new[] { RealmManagement });
        var eval = await evaluator.EvaluateAsync("sub-1", CancellationToken.None);

        Assert.False(eval.Eligible);
        Assert.True(eval.Indeterminate);
        Assert.Contains(eval.Blockers, b => b.StartsWith("INCOMPLETE_CLIENT_AUDIT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AClientListWithoutRealmManagement_IsTreatedAsPartial()
    {
        var evaluator = Build(
            new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients" },
            new[] { new KeycloakClient { Id = "cid-app", ClientId = "app", Enabled = true, ServiceAccountsEnabled = false } });
        var eval = await evaluator.EvaluateAsync("sub-1", CancellationToken.None);

        Assert.False(eval.Eligible);
        Assert.True(eval.Indeterminate);
        Assert.Contains(eval.Blockers, b => b.StartsWith("INCOMPLETE_CLIENT_AUDIT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AServiceAccountClientWhoseUserCannotBeRead_IsAnAuditGap()
    {
        var withSa = new KeycloakClient { Id = "cid-sa", ClientId = "robot", Enabled = true, ServiceAccountsEnabled = true };
        var evaluator = Build(
            new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients" },
            new[] { RealmManagement, withSa },
            path => path.EndsWith("/clients/cid-sa/service-account-user", StringComparison.Ordinal) ? new HttpResponseMessage(HttpStatusCode.Forbidden) : null);
        var eval = await evaluator.EvaluateAsync("sub-1", CancellationToken.None);

        Assert.False(eval.Eligible);
        Assert.Contains(eval.Blockers, b => b.StartsWith("INCOMPLETE_CLIENT_AUDIT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task APositivelyIdentifiedServiceAccount_IsProtected()
    {
        var withSa = new KeycloakClient { Id = "cid-sa", ClientId = "robot", Enabled = true, ServiceAccountsEnabled = true };
        var evaluator = Build(
            new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients" },
            new[] { RealmManagement, withSa },
            path => path.EndsWith("/clients/cid-sa/service-account-user", StringComparison.Ordinal) ? StubHttpMessageHandler.Json(new KeycloakUser { Id = "sub-1", Username = "alice" }) : null);
        var eval = await evaluator.EvaluateAsync("sub-1", CancellationToken.None);

        Assert.False(eval.Eligible);
        Assert.Contains(eval.Blockers, b => b.Contains("service account", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ACompleteAudit_OfAPlainMediaUser_IsEligible()
    {
        var evaluator = Build(new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients" }, new[] { RealmManagement });
        var eval = await evaluator.EvaluateAsync("sub-1", CancellationToken.None);

        Assert.True(eval.Eligible, string.Join("; ", eval.Blockers));
        Assert.False(eval.Indeterminate);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
