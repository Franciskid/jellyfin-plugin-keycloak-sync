using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using Jellyfin.Plugin.KeycloakSync.Configuration;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>Wire DTO of <c>GET /media-bridge/health</c>. Every field is nullable so a missing field is detected, not defaulted.</summary>
public sealed class GuardSpiHealthWire
{
    /// <summary>Gets or sets the status.</summary>
    [JsonPropertyName("status")]
    public string? Status { get; set; }

    /// <summary>Gets or sets the SPI version.</summary>
    [JsonPropertyName("version")]
    public string? Version { get; set; }

    /// <summary>Gets or sets the realm name.</summary>
    [JsonPropertyName("realm")]
    public string? Realm { get; set; }

    /// <summary>Gets or sets the immutable realm id (optional: older SPI builds omit it).</summary>
    [JsonPropertyName("realmId")]
    public string? RealmId { get; set; }

    /// <summary>Gets or sets the bridge client id the SPI accepts tokens from.</summary>
    [JsonPropertyName("clientId")]
    public string? ClientId { get; set; }

    /// <summary>Gets or sets the managed group.</summary>
    [JsonPropertyName("managedGroup")]
    public string? ManagedGroup { get; set; }

    /// <summary>Gets or sets a value indicating whether the managed group exists.</summary>
    [JsonPropertyName("managedGroupExists")]
    public bool? ManagedGroupExists { get; set; }

    /// <summary>Gets or sets the role allowlist.</summary>
    [JsonPropertyName("allowedRoles")]
    public List<string>? AllowedRoles { get; set; }

    /// <summary>Gets or sets the group allowlist.</summary>
    [JsonPropertyName("allowedGroups")]
    public List<string>? AllowedGroups { get; set; }

    /// <summary>Gets or sets a value indicating whether a webhook target is configured.</summary>
    [JsonPropertyName("webhookConfigured")]
    public bool? WebhookConfigured { get; set; }

    /// <summary>Gets or sets a value indicating whether the event listener is enabled on the realm.</summary>
    [JsonPropertyName("listenerEnabled")]
    public bool? ListenerEnabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the realm stores admin events.</summary>
    [JsonPropertyName("adminEventsEnabled")]
    public bool? AdminEventsEnabled { get; set; }

    /// <summary>Gets or sets optional feature capabilities advertised by the SPI (e.g. <c>media-roles</c>, <c>password-hash-import</c>).</summary>
    [JsonPropertyName("capabilities")]
    public List<string>? Capabilities { get; set; }
}

/// <summary>Wire DTO of the flat user object returned by <c>GET /users</c>, <c>GET /users/{sub}</c> and <c>POST /users</c>.</summary>
public sealed class GuardSpiUserWire
{
    /// <summary>Gets or sets the id.</summary>
    [JsonPropertyName("sub")]
    public string? Sub { get; set; }

    /// <summary>Gets or sets the username.</summary>
    [JsonPropertyName("username")]
    public string? Username { get; set; }

    /// <summary>Gets or sets the email.</summary>
    [JsonPropertyName("email")]
    public string? Email { get; set; }

    /// <summary>Gets or sets the first name.</summary>
    [JsonPropertyName("firstName")]
    public string? FirstName { get; set; }

    /// <summary>Gets or sets the last name.</summary>
    [JsonPropertyName("lastName")]
    public string? LastName { get; set; }

    /// <summary>Gets or sets a value indicating whether the user is enabled.</summary>
    [JsonPropertyName("enabled")]
    public bool? Enabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the email is verified.</summary>
    [JsonPropertyName("emailVerified")]
    public bool? EmailVerified { get; set; }

    /// <summary>Gets or sets the creation time (epoch ms).</summary>
    [JsonPropertyName("createdTimestamp")]
    public long? CreatedTimestamp { get; set; }

    /// <summary>Gets or sets a value indicating whether the user comes from user federation.</summary>
    [JsonPropertyName("federated")]
    public bool? Federated { get; set; }

    /// <summary>Gets or sets pending required actions.</summary>
    [JsonPropertyName("requiredActions")]
    public List<string>? RequiredActions { get; set; }

    /// <summary>Gets or sets a value indicating whether the user is in the managed group.</summary>
    [JsonPropertyName("inManagedGroup")]
    public bool? InManagedGroup { get; set; }

    /// <summary>Gets or sets the group paths.</summary>
    [JsonPropertyName("groups")]
    public List<string>? Groups { get; set; }

    /// <summary>Gets or sets effective realm role names.</summary>
    [JsonPropertyName("effectiveRealmRoles")]
    public List<string>? EffectiveRealmRoles { get; set; }

    /// <summary>Gets or sets effective client roles as <c>clientId/role</c> strings.</summary>
    [JsonPropertyName("effectiveClientRoles")]
    public List<string>? EffectiveClientRoles { get; set; }

    /// <summary>Gets or sets the SPI's verdict.</summary>
    [JsonPropertyName("eligibleForJellyfinMutation")]
    public bool? EligibleForJellyfinMutation { get; set; }

    /// <summary>Gets or sets the reasons the SPI would refuse.</summary>
    [JsonPropertyName("refusalReasons")]
    public List<string>? RefusalReasons { get; set; }

    /// <summary>Gets or sets the password setup outcome (create only).</summary>
    [JsonPropertyName("passwordSetup")]
    public string? PasswordSetup { get; set; }
}

/// <summary>Wire DTO of the <c>GET /users</c> envelope.</summary>
public sealed class GuardSpiUserPageWire
{
    /// <summary>Gets or sets the offset.</summary>
    [JsonPropertyName("first")]
    public int? First { get; set; }

    /// <summary>Gets or sets the page size.</summary>
    [JsonPropertyName("max")]
    public int? Max { get; set; }

    /// <summary>Gets or sets the number of users in this page.</summary>
    [JsonPropertyName("count")]
    public int? Count { get; set; }

    /// <summary>Gets or sets the number of raw group members read for this slice, before service accounts were filtered out (optional: older SPI builds omit it).</summary>
    [JsonPropertyName("rawCount")]
    public int? RawCount { get; set; }

    /// <summary>Gets or sets a value indicating whether more raw members may follow this slice (optional: older SPI builds omit it).</summary>
    [JsonPropertyName("hasMore")]
    public bool? HasMore { get; set; }

    /// <summary>Gets or sets the users.</summary>
    [JsonPropertyName("users")]
    public List<GuardSpiUserWire>? Users { get; set; }
}

/// <summary>Wire DTO of every Guard SPI error body: <c>{"error": "...", ...extra}</c>.</summary>
public sealed class GuardSpiErrorWire
{
    /// <summary>Gets or sets the message.</summary>
    [JsonPropertyName("error")]
    public string? Error { get; set; }

    /// <summary>Gets or sets the conflicting field (409).</summary>
    [JsonPropertyName("field")]
    public string? Field { get; set; }

    /// <summary>Gets or sets roles that do not exist (400).</summary>
    [JsonPropertyName("missingRoles")]
    public List<string>? MissingRoles { get; set; }

    /// <summary>Gets or sets roles outside the allowlist (403).</summary>
    [JsonPropertyName("disallowedRoles")]
    public List<string>? DisallowedRoles { get; set; }

    /// <summary>Gets or sets the allowlist (403).</summary>
    [JsonPropertyName("allowedRoles")]
    public List<string>? AllowedRoles { get; set; }

    /// <summary>Gets or sets the policy refusal reasons (403).</summary>
    [JsonPropertyName("refusalReasons")]
    public List<string>? RefusalReasons { get; set; }

    /// <summary>Gets or sets the password-policy error (400).</summary>
    [JsonPropertyName("policyError")]
    public string? PolicyError { get; set; }

    /// <summary>Gets or sets the password-policy parameters (400).</summary>
    [JsonPropertyName("policyParameters")]
    public List<string>? PolicyParameters { get; set; }

    /// <summary>Gets or sets a machine-readable reason (500 <c>CREDENTIAL_UPDATE_FAILED</c>).</summary>
    [JsonPropertyName("reason")]
    public string? Reason { get; set; }

    /// <summary>Gets a value indicating whether this is the SPI's protected-service-account refusal (403 <c>SERVICE_ACCOUNT</c>).</summary>
    [JsonIgnore]
    public bool IsServiceAccount => string.Equals(Reason, "SERVICE_ACCOUNT", StringComparison.Ordinal);

    /// <summary>Gets a value indicating whether this is the SPI's "User not found" body.</summary>
    [JsonIgnore]
    public bool IsUserNotFound => string.Equals(Error?.Trim().TrimEnd('.'), "User not found", StringComparison.OrdinalIgnoreCase);

    /// <summary>Gets a one-line description including the structured fields.</summary>
    /// <returns>The description.</returns>
    public string Describe()
    {
        var parts = new List<string> { Error ?? "(no message)" };
        if (!string.IsNullOrEmpty(Field))
        {
            parts.Add("field=" + Field);
        }

        if (MissingRoles is { Count: > 0 })
        {
            parts.Add("missingRoles=" + string.Join(",", MissingRoles));
        }

        if (DisallowedRoles is { Count: > 0 })
        {
            parts.Add("disallowedRoles=" + string.Join(",", DisallowedRoles));
        }

        if (RefusalReasons is { Count: > 0 })
        {
            parts.Add("refusalReasons=" + string.Join(",", RefusalReasons));
        }

        if (!string.IsNullOrEmpty(PolicyError))
        {
            parts.Add("policyError=" + PolicyError);
        }

        if (!string.IsNullOrEmpty(Reason))
        {
            parts.Add("reason=" + Reason);
        }

        return string.Join("; ", parts);
    }
}

/// <summary>Validated Guard SPI health document.</summary>
public sealed class GuardSpiHealth
{
    /// <summary>Gets or sets the status (<c>ok</c>).</summary>
    public string Status { get; set; } = string.Empty;

    /// <summary>Gets or sets the SPI version.</summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>Gets or sets the realm.</summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>Gets or sets the immutable realm id, or null when the SPI does not report it.</summary>
    public string? RealmId { get; set; }

    /// <summary>Gets or sets the client id the SPI accepts.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Gets or sets the managed group the SPI enforces.</summary>
    public string ManagedGroup { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the managed group exists.</summary>
    public bool ManagedGroupExists { get; set; }

    /// <summary>Gets or sets the media roles the SPI allows.</summary>
    public IReadOnlyList<string> AllowedRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets the media groups the SPI allows.</summary>
    public IReadOnlyList<string> AllowedGroups { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets a value indicating whether the SPI has a webhook target.</summary>
    public bool WebhookConfigured { get; set; }

    /// <summary>Gets or sets a value indicating whether the SPI event listener is enabled on the realm.</summary>
    public bool ListenerEnabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the realm stores admin events.</summary>
    public bool AdminEventsEnabled { get; set; }

    /// <summary>Gets or sets optional feature capabilities advertised by the SPI.</summary>
    public IReadOnlyList<string> Capabilities { get; set; } = Array.Empty<string>();

    /// <summary>Returns whether the SPI advertised <paramref name="capability"/>.</summary>
    /// <param name="capability">The capability name.</param>
    /// <returns>True when present.</returns>
    public bool HasCapability(string capability) => Capabilities.Contains(capability, StringComparer.Ordinal);

    /// <summary>Maps and validates the wire DTO. Throws a protocol error for missing fields.</summary>
    /// <param name="wire">The wire DTO.</param>
    /// <returns>The health.</returns>
    public static GuardSpiHealth FromWire(GuardSpiHealthWire? wire)
    {
        if (wire is null)
        {
            throw GuardSpiProtocol.Error("health body is empty");
        }

        var missing = new List<string>();
        Require(wire.Status, "status", missing);
        Require(wire.Version, "version", missing);
        Require(wire.Realm, "realm", missing);
        Require(wire.ClientId, "clientId", missing);
        Require(wire.ManagedGroup, "managedGroup", missing);
        Require(wire.ManagedGroupExists, "managedGroupExists", missing);
        Require(wire.AllowedRoles, "allowedRoles", missing);
        Require(wire.AllowedGroups, "allowedGroups", missing);
        Require(wire.WebhookConfigured, "webhookConfigured", missing);
        Require(wire.ListenerEnabled, "listenerEnabled", missing);
        Require(wire.AdminEventsEnabled, "adminEventsEnabled", missing);
        if (missing.Count > 0)
        {
            throw GuardSpiProtocol.Error("health is missing " + string.Join(", ", missing));
        }

        return new GuardSpiHealth
        {
            Status = wire.Status!,
            Version = wire.Version!,
            Realm = wire.Realm!,
            RealmId = string.IsNullOrWhiteSpace(wire.RealmId) ? null : wire.RealmId.Trim(),
            ClientId = wire.ClientId!,
            ManagedGroup = wire.ManagedGroup!,
            ManagedGroupExists = wire.ManagedGroupExists!.Value,
            AllowedRoles = wire.AllowedRoles!.ToList(),
            AllowedGroups = wire.AllowedGroups!.ToList(),
            WebhookConfigured = wire.WebhookConfigured!.Value,
            ListenerEnabled = wire.ListenerEnabled!.Value,
            AdminEventsEnabled = wire.AdminEventsEnabled!.Value,
            Capabilities = wire.Capabilities?.Where(c => !string.IsNullOrWhiteSpace(c)).ToList() ?? new List<string>()
        };
    }

    /// <summary>Lists every way the SPI's policy differs from the plugin configuration. Empty = compatible.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>Mismatches.</returns>
    public IReadOnlyList<string> PolicyMismatches(PluginConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var problems = new List<string>();
        if (!string.Equals(Status, "ok", StringComparison.Ordinal))
        {
            problems.Add($"status is '{Status}', not 'ok'");
        }

        if (!string.Equals(Realm, config.Realm, StringComparison.Ordinal))
        {
            problems.Add($"realm '{Realm}' != configured '{config.Realm}'");
        }

        if (!string.Equals(ClientId, config.BridgeClientId, StringComparison.Ordinal))
        {
            problems.Add($"clientId '{ClientId}' != configured bridge client '{config.BridgeClientId}'");
        }

        if (!string.Equals(ManagedGroup, config.ManagedGroupName, StringComparison.Ordinal))
        {
            problems.Add($"managedGroup '{ManagedGroup}' != configured '{config.ManagedGroupName}'");
        }

        if (!ManagedGroupExists)
        {
            problems.Add($"managed group '{ManagedGroup}' does not exist in the realm");
        }

        foreach (var role in new[] { config.JellyfinUserRole, config.SeerrUserRole })
        {
            if (!string.IsNullOrWhiteSpace(role) && !AllowedRoles.Contains(role, StringComparer.Ordinal))
            {
                problems.Add($"role '{role}' is not in the SPI allowedRoles");
            }
        }

        return problems;
    }

    private static void Require(object? value, string name, List<string> missing)
    {
        if (value is null)
        {
            missing.Add(name);
        }
    }
}

/// <summary>Outcome class of the Guard SPI health probe.</summary>
public enum GuardSpiProbeStatus
{
    /// <summary>200 with a valid document whose status is <c>ok</c>.</summary>
    Healthy,

    /// <summary>404: the SPI is not installed (or the realm does not exist).</summary>
    Absent,

    /// <summary>401/403: the SPI is installed but refused the bridge token.</summary>
    Unauthorized,

    /// <summary>5xx, a non-ok status or a malformed document.</summary>
    Unhealthy,

    /// <summary>Network failure or discovery/token failure.</summary>
    Unreachable
}

/// <summary>Result of probing <c>GET /media-bridge/health</c>.</summary>
public sealed class GuardSpiProbeResult
{
    /// <summary>Gets or sets the status.</summary>
    public GuardSpiProbeStatus Status { get; set; }

    /// <summary>Gets or sets the HTTP status, when there was a response.</summary>
    public int? HttpStatus { get; set; }

    /// <summary>Gets or sets the validated health document (only when <see cref="GuardSpiProbeStatus.Healthy"/>).</summary>
    public GuardSpiHealth? Health { get; set; }

    /// <summary>Gets or sets a human-readable detail.</summary>
    public string Detail { get; set; } = string.Empty;

    /// <summary>Gets or sets the policy mismatches against the plugin configuration.</summary>
    public IReadOnlyList<string> PolicyMismatches { get; set; } = Array.Empty<string>();

    /// <summary>Gets a value indicating whether the SPI is installed (any answer other than 404/unreachable).</summary>
    public bool Detected => Status is GuardSpiProbeStatus.Healthy or GuardSpiProbeStatus.Unauthorized or GuardSpiProbeStatus.Unhealthy;

    /// <summary>Gets a value indicating whether writes may be routed to the SPI.</summary>
    public bool CanRouteWrites => Status == GuardSpiProbeStatus.Healthy && Health is not null && PolicyMismatches.Count == 0;

    /// <summary>Gets a value indicating whether reads may be routed to the SPI.</summary>
    public bool CanRouteReads => Status == GuardSpiProbeStatus.Healthy && Health is not null;
}

/// <summary>Validated Guard SPI view of one user (the flat <c>GET /users/{sub}</c> object).</summary>
public sealed class GuardSpiVerdict
{
    /// <summary>Gets or sets the user.</summary>
    public KeycloakUser User { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether the user is federated.</summary>
    public bool Federated { get; set; }

    /// <summary>Gets or sets a value indicating whether the user is in the managed group.</summary>
    public bool InManagedGroup { get; set; }

    /// <summary>Gets or sets a value indicating whether Keycloak would allow a mutation.</summary>
    public bool Eligible { get; set; }

    /// <summary>Gets or sets the reasons it would refuse.</summary>
    public IReadOnlyList<string> RefusalReasons { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets group paths.</summary>
    public IReadOnlyList<string> Groups { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets effective realm role names.</summary>
    public IReadOnlyList<string> EffectiveRealmRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets effective client roles as <c>clientId/role</c>.</summary>
    public IReadOnlyList<string> EffectiveClientRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets the password setup outcome (create only).</summary>
    public string? PasswordSetup { get; set; }

    /// <summary>Maps and validates the wire DTO. Throws a protocol error for missing fields.</summary>
    /// <param name="wire">The wire user.</param>
    /// <returns>The verdict.</returns>
    public static GuardSpiVerdict FromWire(GuardSpiUserWire? wire)
    {
        if (wire is null)
        {
            throw GuardSpiProtocol.Error("user body is empty");
        }

        var missing = new List<string>();
        if (string.IsNullOrWhiteSpace(wire.Sub))
        {
            missing.Add("sub");
        }

        if (string.IsNullOrWhiteSpace(wire.Username))
        {
            missing.Add("username");
        }

        AddIfNull(wire.Enabled, "enabled", missing);
        AddIfNull(wire.EmailVerified, "emailVerified", missing);
        AddIfNull(wire.Federated, "federated", missing);
        AddIfNull(wire.RequiredActions, "requiredActions", missing);
        AddIfNull(wire.InManagedGroup, "inManagedGroup", missing);
        AddIfNull(wire.Groups, "groups", missing);
        AddIfNull(wire.EffectiveRealmRoles, "effectiveRealmRoles", missing);
        AddIfNull(wire.EffectiveClientRoles, "effectiveClientRoles", missing);
        AddIfNull(wire.EligibleForJellyfinMutation, "eligibleForJellyfinMutation", missing);
        AddIfNull(wire.RefusalReasons, "refusalReasons", missing);
        if (missing.Count > 0)
        {
            throw GuardSpiProtocol.Error("user object is missing " + string.Join(", ", missing));
        }

        if (wire.EffectiveClientRoles!.Any(r => string.IsNullOrEmpty(r) || r.IndexOf('/', StringComparison.Ordinal) <= 0))
        {
            throw GuardSpiProtocol.Error("effectiveClientRoles entries must be 'clientId/role' strings");
        }

        var eligible = wire.EligibleForJellyfinMutation!.Value;
        if (eligible && wire.RefusalReasons!.Count > 0)
        {
            throw GuardSpiProtocol.Error("user is reported eligible but carries refusal reasons");
        }

        return new GuardSpiVerdict
        {
            User = new KeycloakUser
            {
                Id = wire.Sub!,
                Username = wire.Username!,
                Email = wire.Email,
                FirstName = wire.FirstName,
                LastName = wire.LastName,
                Enabled = wire.Enabled!.Value,
                EmailVerified = wire.EmailVerified!.Value,
                CreatedTimestamp = wire.CreatedTimestamp,
                FederationLink = wire.Federated!.Value ? "federated" : null,
                RequiredActions = wire.RequiredActions!.ToList()
            },
            Federated = wire.Federated!.Value,
            InManagedGroup = wire.InManagedGroup!.Value,
            Eligible = eligible,
            RefusalReasons = wire.RefusalReasons!.ToList(),
            Groups = wire.Groups!.ToList(),
            EffectiveRealmRoles = wire.EffectiveRealmRoles!.ToList(),
            EffectiveClientRoles = wire.EffectiveClientRoles!.ToList(),
            PasswordSetup = wire.PasswordSetup
        };
    }

    private static void AddIfNull(object? value, string name, List<string> missing)
    {
        if (value is null)
        {
            missing.Add(name);
        }
    }
}

/// <summary>Helpers for Guard SPI protocol errors.</summary>
public static class GuardSpiProtocol
{
    /// <summary>The password setup values the SPI may return.</summary>
    public static readonly IReadOnlyList<string> PasswordSetupValues = new[] { "none", "password_set", "hash_imported", "email_queued", "email_failed" };

    /// <summary>Builds a protocol-error exception (the SPI answered something the contract does not allow).</summary>
    /// <param name="detail">Detail.</param>
    /// <param name="statusCode">The HTTP status.</param>
    /// <param name="body">The body.</param>
    /// <returns>The exception.</returns>
    public static KeycloakApiException Error(string detail, int? statusCode = null, string? body = null)
        => new($"Guard SPI protocol error: {detail}.", statusCode, body) { IsProtocolError = true };
}
