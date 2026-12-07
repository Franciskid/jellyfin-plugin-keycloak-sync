using System.Text.Json;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class KeycloakExportGeneratorTests
{
    private static PluginConfiguration Config() => new()
    {
        Realm = "media",
        AuthClientId = "jellyfin-auth",
        BridgeClientId = "jellyfin-bridge",
        JellyfinUserRole = "jellyfin-user",
        SeerrUserRole = "seerr-user",
        ManagedGroupName = "jellyfin-managed"
    };

    [Fact]
    public void GeneratePartialImport_ParsesCleanly_ContainsNoSecrets_AndHasLeastPrivilegeObjects()
    {
        var json = KeycloakExportGenerator.GeneratePartialImport(Config(), keycloakMajorVersion: 26, includeViewRealm: false);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        // 1. Recursive check: NO "secret" property anywhere in the entire export
        AssertNoPropertyNamed(root, "secret");

        Assert.Equal("SKIP", root.GetProperty("ifResourceExists").GetString());
        Assert.Equal("media", root.GetProperty("realm").GetString());

        // 2. Realm roles: jellyfin-user, seerr-user
        var realmRoles = root.GetProperty("roles").GetProperty("realm").EnumerateArray()
            .Select(r => r.GetProperty("name").GetString()).ToList();
        Assert.Contains("jellyfin-user", realmRoles);
        Assert.Contains("seerr-user", realmRoles);

        // 3. Managed group: jellyfin-managed
        var groups = root.GetProperty("groups").EnumerateArray().ToList();
        var managed = Assert.Single(groups);
        Assert.Equal("jellyfin-managed", managed.GetProperty("name").GetString());
        Assert.Equal("/jellyfin-managed", managed.GetProperty("path").GetString());

        // 4. Clients: jellyfin-auth (DAG only) and jellyfin-bridge (service account only)
        var clients = root.GetProperty("clients").EnumerateArray().ToDictionary(c => c.GetProperty("clientId").GetString()!);
        Assert.True(clients.ContainsKey("jellyfin-auth"));
        Assert.True(clients.ContainsKey("jellyfin-bridge"));

        var auth = clients["jellyfin-auth"];
        Assert.False(auth.GetProperty("publicClient").GetBoolean());
        Assert.True(auth.GetProperty("directAccessGrantsEnabled").GetBoolean());
        Assert.False(auth.GetProperty("standardFlowEnabled").GetBoolean());
        Assert.False(auth.GetProperty("serviceAccountsEnabled").GetBoolean());

        var bridge = clients["jellyfin-bridge"];
        Assert.False(bridge.GetProperty("publicClient").GetBoolean());
        Assert.False(bridge.GetProperty("directAccessGrantsEnabled").GetBoolean());
        Assert.False(bridge.GetProperty("standardFlowEnabled").GetBoolean());
        Assert.True(bridge.GetProperty("serviceAccountsEnabled").GetBoolean());

        // 5. Service account user: read-only realm-management roles ONLY (NO manage-users, NO manage-realm, NO realm-admin)
        var users = root.GetProperty("users").EnumerateArray().ToList();
        var svc = Assert.Single(users);
        Assert.Equal("service-account-jellyfin-bridge", svc.GetProperty("username").GetString());
        Assert.Equal("jellyfin-bridge", svc.GetProperty("serviceAccountClientId").GetString());

        var rmRoles = svc.GetProperty("clientRoles").GetProperty("realm-management").EnumerateArray()
            .Select(r => r.GetString()!).ToList();
        Assert.Equal(
            new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients", "view-events" },
            rmRoles);
        Assert.DoesNotContain("manage-users", rmRoles);
        Assert.DoesNotContain("manage-realm", rmRoles);
        Assert.DoesNotContain("realm-admin", rmRoles);
        Assert.DoesNotContain("view-realm", rmRoles);
    }

    [Fact]
    public void GeneratePartialImport_IncludesViewRealmOnlyWhenRequested_AndBasicScopeOnlyForKeycloak25Plus()
    {
        // Keycloak 24: NO 'basic' scope
        using (var kc24 = JsonDocument.Parse(KeycloakExportGenerator.GeneratePartialImport(Config(), keycloakMajorVersion: 24, includeViewRealm: false)))
        {
            foreach (var client in kc24.RootElement.GetProperty("clients").EnumerateArray())
            {
                var scopes = client.GetProperty("defaultClientScopes").EnumerateArray().Select(s => s.GetString()!).ToList();
                Assert.DoesNotContain("basic", scopes);
                Assert.Contains("roles", scopes);
            }
        }

        // Keycloak 25 with includeViewRealm = true: HAS 'basic' scope and 'view-realm' role (still NO manage-users/manage-realm)
        using (var kc25 = JsonDocument.Parse(KeycloakExportGenerator.GeneratePartialImport(Config(), keycloakMajorVersion: 25, includeViewRealm: true)))
        {
            foreach (var client in kc25.RootElement.GetProperty("clients").EnumerateArray())
            {
                var scopes = client.GetProperty("defaultClientScopes").EnumerateArray().Select(s => s.GetString()!).ToList();
                Assert.Contains("basic", scopes);
            }

            var svc = Assert.Single(kc25.RootElement.GetProperty("users").EnumerateArray());
            var rmRoles = svc.GetProperty("clientRoles").GetProperty("realm-management").EnumerateArray()
                .Select(r => r.GetString()!).ToList();
            Assert.Contains("view-realm", rmRoles);
            Assert.DoesNotContain("manage-users", rmRoles);
            Assert.DoesNotContain("manage-realm", rmRoles);
        }
    }

    [Fact]
    public void GenerateKcadmScript_ContainsExpectedEntities_AndNoWriteRoles()
    {
        var script = KeycloakExportGenerator.GenerateKcadmScript(Config(), includeViewRealm: false);

        Assert.Contains("jellyfin-auth", script, StringComparison.Ordinal);
        Assert.Contains("jellyfin-bridge", script, StringComparison.Ordinal);
        Assert.Contains("jellyfin-user", script, StringComparison.Ordinal);
        Assert.Contains("seerr-user", script, StringComparison.Ordinal);
        Assert.Contains("jellyfin-managed", script, StringComparison.Ordinal);
        Assert.Contains("service-account-jellyfin-bridge", script, StringComparison.Ordinal);
        Assert.Contains("--rolename 'view-users'", script, StringComparison.Ordinal);
        Assert.DoesNotContain("manage-users", script, StringComparison.Ordinal);
        Assert.DoesNotContain("manage-realm", script, StringComparison.Ordinal);
    }

    [Fact]
    public void BridgeReadRoles_MatchWhatTheRouterRequires_IncludingViewClients()
    {
        Assert.Equal(KeycloakClientRouter.RequiredReadRoles, KeycloakExportGenerator.BridgeReadRoles);
        Assert.Contains("view-clients", KeycloakExportGenerator.BridgeReadRoles);
    }

    [Fact]
    public void GenerateKcadmScript_UsesKcadmVariableForEveryCall_AndGrantsViewClients()
    {
        var script = KeycloakExportGenerator.GenerateKcadmScript(Config(), includeViewRealm: false);
        var commands = script.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToList();

        Assert.Contains("KCADM=\"${KCADM:-kcadm.sh}\"", commands);
        Assert.DoesNotContain(commands, l => l.StartsWith("kcadm.sh", StringComparison.Ordinal) || l.Contains("|| kcadm.sh", StringComparison.Ordinal));
        Assert.Contains("--rolename 'view-clients'", script, StringComparison.Ordinal);

        // Every Keycloak call goes through "$KCADM".
        var calls = commands.Count(l => l.Contains("\"$KCADM\"", StringComparison.Ordinal));
        Assert.True(calls >= 6, "expected every client, role, group and grant command to use $KCADM");
    }

    [Fact]
    public void GenerateKcadmScript_MatchesTheGroupAsAFixedWholeLineString()
    {
        var snippet = KeycloakExportGenerator.KcadmGroupSnippet(Config());
        Assert.Contains("grep -xF -- 'jellyfin-managed'", snippet, StringComparison.Ordinal);
        Assert.DoesNotContain("grep -q '\"name\"", snippet, StringComparison.Ordinal);
        Assert.StartsWith("KCADM=\"${KCADM:-kcadm.sh}\"\nREALM='media'\n", snippet, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("media'; rm -rf / #")]
    [InlineData("media\necho pwned")]
    [InlineData("$(id)")]
    [InlineData("")]
    public void GenerateKcadmScript_RefusesUnsafeRealmNames(string realm)
    {
        var config = Config();
        config.Realm = realm;
        Assert.Throws<ArgumentException>(() => KeycloakExportGenerator.GenerateKcadmScript(config, includeViewRealm: false));
    }

    [Fact]
    public void Snippets_DegradeToACommentForUnsafeNames()
    {
        var config = Config();
        config.ManagedGroupName = "media`whoami`";
        var group = KeycloakExportGenerator.KcadmGroupSnippet(config);
        Assert.StartsWith("# Not generated", group, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", group, StringComparison.Ordinal);

        var roles = KeycloakExportGenerator.KcadmBridgeRolesSnippet(Config(), new[] { "view-users", "x'; drop" });
        Assert.StartsWith("# Not generated", roles, StringComparison.Ordinal);
        Assert.DoesNotContain("'; drop", roles, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("media", true)]
    [InlineData("jellyfin-managed", true)]
    [InlineData("Media Users", true)]
    [InlineData("a.b_c@d:e-f", true)]
    [InlineData("-leading", false)]
    [InlineData("quote'", false)]
    [InlineData("tab\t", false)]
    [InlineData(null, false)]
    public void IsSafeName_AllowsOnlyPlainNames(string? value, bool expected)
    {
        Assert.Equal(expected, KeycloakExportGenerator.IsSafeName(value));
    }

    private static void AssertNoPropertyNamed(JsonElement element, string forbiddenName)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    Assert.False(
                        string.Equals(prop.Name, forbiddenName, StringComparison.OrdinalIgnoreCase),
                        $"Forbidden property '{prop.Name}' found in Keycloak export.");
                    AssertNoPropertyNamed(prop.Value, forbiddenName);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    AssertNoPropertyNamed(item, forbiddenName);
                }

                break;
        }
    }
}
