using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Jellyfin.Plugin.KeycloakSync.Configuration;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>
/// Generates the one-file Keycloak setup: a Partial Import JSON (Realm Settings > Partial Import)
/// with the <c>jellyfin-auth</c> and <c>jellyfin-bridge</c> clients, the <c>jellyfin-user</c> and
/// <c>seerr-user</c> realm roles, the <c>jellyfin-managed</c> group, and the
/// <c>service-account-jellyfin-bridge</c> user with its read-only <c>realm-management</c> roles,
/// plus an idempotent <c>kcadm.sh</c> script doing the same. No secrets are included: Keycloak
/// generates them and the admin pastes them into the plugin.
/// </summary>
public static class KeycloakExportGenerator
{
    /// <summary>
    /// The read-only roles granted to the bridge service account. <c>view-clients</c> is required by the
    /// stock media-only audit (it pages every client to resolve client-role composites).
    /// </summary>
    public static readonly IReadOnlyList<string> BridgeReadRoles = KeycloakClientRouter.RequiredReadRoles;

    private static readonly System.Text.RegularExpressions.Regex SafeName = new(
        "^[A-Za-z0-9][A-Za-z0-9 ._@:-]{0,99}$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(50));

    /// <summary>
    /// Whether a realm, client id, role or group name is safe to put in a generated script: letters,
    /// digits, space and <c>._@:-</c>, at most 100 characters, no leading punctuation. Values are
    /// single-quoted anyway; this also keeps them out of comments and <c>grep</c> patterns.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns>Whether it is safe.</returns>
    public static bool IsSafeName(string? value) => value is not null && SafeName.IsMatch(value);

    /// <summary>Builds the Partial Import JSON.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="keycloakMajorVersion">Target Keycloak major version (25+ adds the <c>basic</c> scope that carries <c>sub</c>).</param>
    /// <param name="includeViewRealm">Whether to grant the optional <c>view-realm</c> role too.</param>
    /// <returns>Indented JSON.</returns>
    public static string GeneratePartialImport(PluginConfiguration config, int keycloakMajorVersion, bool includeViewRealm)
    {
        ArgumentNullException.ThrowIfNull(config);
        var defaultScopes = new JsonArray("profile", "email", "roles");
        if (keycloakMajorVersion >= 25)
        {
            defaultScopes.Add("basic");
        }

        var bridgeRoles = BridgeReadRoles.ToList();
        if (includeViewRealm)
        {
            bridgeRoles.Add("view-realm");
        }

        var root = new JsonObject
        {
            ["ifResourceExists"] = "SKIP",
            ["realm"] = config.Realm,
            ["roles"] = new JsonObject
            {
                ["realm"] = new JsonArray(
                    RealmRole(config.JellyfinUserRole, "Grants sign-in to Jellyfin (Keycloak Sync)."),
                    RealmRole(config.SeerrUserRole, "Grants request access in Seerr (Keycloak Sync)."))
            },
            ["groups"] = new JsonArray(new JsonObject
            {
                ["name"] = config.ManagedGroupName,
                ["path"] = "/" + config.ManagedGroupName,
                ["attributes"] = new JsonObject(),
                ["realmRoles"] = new JsonArray(),
                ["clientRoles"] = new JsonObject(),
                ["subGroups"] = new JsonArray()
            }),
            ["clients"] = new JsonArray(
                new JsonObject
                {
                    ["clientId"] = config.AuthClientId,
                    ["name"] = "Jellyfin sign-in (Keycloak Sync)",
                    ["description"] = "Direct Access Grants only. Used by Jellyfin to verify usernames and passwords from TV, mobile and web clients.",
                    ["enabled"] = true,
                    ["protocol"] = "openid-connect",
                    ["publicClient"] = false,
                    ["clientAuthenticatorType"] = "client-secret",
                    ["standardFlowEnabled"] = false,
                    ["implicitFlowEnabled"] = false,
                    ["directAccessGrantsEnabled"] = true,
                    ["serviceAccountsEnabled"] = false,
                    ["frontchannelLogout"] = false,
                    ["fullScopeAllowed"] = true,
                    ["defaultClientScopes"] = defaultScopes.DeepClone(),
                    ["optionalClientScopes"] = new JsonArray(),
                    ["attributes"] = new JsonObject
                    {
                        ["access.token.lifespan"] = "120",
                        ["use.refresh.tokens"] = "true",
                        ["client_credentials.use_refresh_token"] = "false",
                        ["oauth2.device.authorization.grant.enabled"] = "false",
                        ["oidc.ciba.grant.enabled"] = "false"
                    }
                },
                new JsonObject
                {
                    ["clientId"] = config.BridgeClientId,
                    ["name"] = "Jellyfin bridge (Keycloak Sync)",
                    ["description"] = "Service account used by Jellyfin to read users, groups, roles and admin events.",
                    ["enabled"] = true,
                    ["protocol"] = "openid-connect",
                    ["publicClient"] = false,
                    ["clientAuthenticatorType"] = "client-secret",
                    ["standardFlowEnabled"] = false,
                    ["implicitFlowEnabled"] = false,
                    ["directAccessGrantsEnabled"] = false,
                    ["serviceAccountsEnabled"] = true,
                    ["frontchannelLogout"] = false,
                    ["fullScopeAllowed"] = true,
                    ["defaultClientScopes"] = defaultScopes.DeepClone(),
                    ["optionalClientScopes"] = new JsonArray(),
                    ["attributes"] = new JsonObject { ["access.token.lifespan"] = "300" }
                }),
            ["users"] = new JsonArray(new JsonObject
            {
                ["username"] = "service-account-" + config.BridgeClientId,
                ["enabled"] = true,
                ["serviceAccountClientId"] = config.BridgeClientId,
                ["realmRoles"] = new JsonArray("default-roles-" + (config.Realm ?? string.Empty).ToLowerInvariant()),
                ["clientRoles"] = new JsonObject
                {
                    ["realm-management"] = new JsonArray(bridgeRoles.Select(r => (JsonNode)JsonValue.Create(r)!).ToArray())
                }
            })
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>Builds the equivalent idempotent <c>kcadm.sh</c> script.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="includeViewRealm">Whether to grant the optional <c>view-realm</c> role too.</param>
    /// <returns>The script.</returns>
    /// <exception cref="ArgumentException">A realm, client, role or group name is not safe to script.</exception>
    public static string GenerateKcadmScript(PluginConfiguration config, bool includeViewRealm)
    {
        ArgumentNullException.ThrowIfNull(config);
        var invalid = InvalidNames(config);
        if (invalid.Count > 0)
        {
            throw new ArgumentException("Cannot generate a script for unsafe names: " + string.Join(", ", invalid) + ". Allowed: letters, digits, space and ._@:- (max 100).", nameof(config));
        }

        var roles = BridgeReadRoles.ToList();
        if (includeViewRealm)
        {
            roles.Add("view-realm");
        }

        var sb = new StringBuilder();
        sb.AppendLine("#!/usr/bin/env bash");
        sb.AppendLine("# Keycloak Sync setup for realm " + config.Realm + " (idempotent: re-running skips what exists).");
        sb.AppendLine("# Log in first, e.g.: kcadm.sh config credentials --server https://auth.example.com --realm master --user admin");
        sb.AppendLine("# Set KCADM to the full path of kcadm.sh if it is not on PATH.");
        sb.AppendLine("set -euo pipefail");
        sb.Append(Header(config, true));
        sb.AppendLine();
        sb.AppendLine(ClientSnippet(config.AuthClientId, "-s standardFlowEnabled=false -s implicitFlowEnabled=false -s directAccessGrantsEnabled=true -s serviceAccountsEnabled=false"));
        sb.AppendLine(ClientSnippet(config.BridgeClientId, "-s standardFlowEnabled=false -s directAccessGrantsEnabled=false -s serviceAccountsEnabled=true"));
        sb.AppendLine();
        sb.AppendLine(KcadmRoleSnippet(config, config.JellyfinUserRole, includeHeader: false));
        sb.AppendLine(KcadmRoleSnippet(config, config.SeerrUserRole, includeHeader: false));
        sb.AppendLine(KcadmGroupSnippet(config, includeHeader: false));
        sb.AppendLine(KcadmBridgeRolesSnippet(config, roles, includeHeader: false));
        sb.AppendLine();
        sb.AppendLine("echo \"Done. Copy both client secrets from Clients > <client> > Credentials into Jellyfin > Keycloak Sync > Setup.\"");
        return sb.ToString();
    }

    /// <summary>Snippet creating one realm role.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="role">The role.</param>
    /// <param name="includeHeader">Whether to include the KCADM and REALM variables.</param>
    /// <returns>The snippet (a comment when a name is unsafe).</returns>
    public static string KcadmRoleSnippet(PluginConfiguration config, string role, bool includeHeader = true)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (!IsSafeName(role) || !IsSafeName(config.Realm))
        {
            return Unsafe(role);
        }

        return Header(config, includeHeader) + "\"$KCADM\" get roles/" + Sh(role) + " -r \"$REALM\" >/dev/null 2>&1 || \"$KCADM\" create roles -r \"$REALM\" -s name=" + Sh(role);
    }

    /// <summary>Snippet creating the managed group.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="includeHeader">Whether to include the KCADM and REALM variables.</param>
    /// <returns>The snippet (a comment when a name is unsafe).</returns>
    public static string KcadmGroupSnippet(PluginConfiguration config, bool includeHeader = true)
    {
        ArgumentNullException.ThrowIfNull(config);
        var group = config.ManagedGroupName;
        if (!IsSafeName(group) || !IsSafeName(config.Realm))
        {
            return Unsafe(group);
        }

        // Exact, fixed-string, whole-line match on the bare name (no regex or JSON-format assumptions);
        // grep reads all input (no -q) so pipefail never sees a SIGPIPE from kcadm.
        return Header(config, includeHeader)
            + "\"$KCADM\" get groups -r \"$REALM\" -q search=" + Sh(group) + " -q exact=true --fields name --format csv --noquotes | grep -xF -- " + Sh(group) + " >/dev/null"
            + " || \"$KCADM\" create groups -r \"$REALM\" -s name=" + Sh(group);
    }

    /// <summary>Snippet granting realm-management roles to the bridge service account.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="roles">Roles to grant.</param>
    /// <param name="includeHeader">Whether to include the KCADM and REALM variables.</param>
    /// <returns>The snippet (a comment when a name is unsafe).</returns>
    public static string KcadmBridgeRolesSnippet(PluginConfiguration config, IEnumerable<string> roles, bool includeHeader = true)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(roles);
        var list = roles.ToList();
        var bad = list.Where(r => !IsSafeName(r)).ToList();
        if (bad.Count > 0 || !IsSafeName(config.BridgeClientId) || !IsSafeName(config.Realm))
        {
            return Unsafe(bad.Count > 0 ? string.Join(", ", bad) : config.BridgeClientId);
        }

        var args = string.Join(" ", list.Select(r => "--rolename " + Sh(r)));
        return Header(config, includeHeader) + "\"$KCADM\" add-roles -r \"$REALM\" --uusername " + Sh("service-account-" + config.BridgeClientId) + " --cclientid realm-management " + args;
    }

    private static List<string> InvalidNames(PluginConfiguration config)
        => new[]
            {
                ("realm", config.Realm),
                ("auth client", config.AuthClientId),
                ("bridge client", config.BridgeClientId),
                ("Jellyfin role", config.JellyfinUserRole),
                ("Seerr role", config.SeerrUserRole),
                ("managed group", config.ManagedGroupName)
            }
            .Where(p => !IsSafeName(p.Item2))
            .Select(p => p.Item1)
            .ToList();

    private static string ClientSnippet(string clientId, string flags)
        => "\"$KCADM\" get clients -r \"$REALM\" -q clientId=" + Sh(clientId) + " --fields clientId --format csv --noquotes | grep -xF -- " + Sh(clientId) + " >/dev/null || \\\n"
            + "  \"$KCADM\" create clients -r \"$REALM\" -s clientId=" + Sh(clientId) + " -s enabled=true -s publicClient=false \\\n    " + flags;

    private static string Header(PluginConfiguration config, bool includeHeader)
        => includeHeader ? "KCADM=\"${KCADM:-kcadm.sh}\"\nREALM=" + Sh(config.Realm) + "\n" : string.Empty;

    private static string Unsafe(string? name)
        => "# Not generated: '" + new string((name ?? string.Empty).Where(c => !char.IsControl(c)).Take(100).ToArray()).Replace("'", string.Empty, StringComparison.Ordinal) + "' is not a safe Keycloak name (letters, digits, space and ._@:- only).";

    private static JsonObject RealmRole(string name, string description) => new()
    {
        ["name"] = name,
        ["description"] = description,
        ["composite"] = false,
        ["clientRole"] = false
    };

    private static string Sh(string? value) => "'" + (value ?? string.Empty).Replace("'", "'\\''", StringComparison.Ordinal) + "'";
}
