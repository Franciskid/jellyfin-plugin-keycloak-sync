using System;
using MediaBrowser.Model.Plugins;

namespace Jellyfin.Plugin.KeycloakSync.Configuration;

/// <summary>
/// How outbound (Jellyfin to Keycloak) mutations are allowed to reach Keycloak.
/// </summary>
public enum OutboundMutationMode
{
    /// <summary>Read-only (Milestone 1). No create, password sync or delete.</summary>
    Disabled = 0,

    /// <summary>Use the Tier 2 Guard SPI (<c>/realms/{realm}/media-bridge</c>) when detected.</summary>
    GuardSpi = 1,

    /// <summary>Standard Admin API against a dedicated media-only realm.</summary>
    DedicatedRealm = 2,

    /// <summary>Standard Admin API restricted by Keycloak 26.2+ fine-grained admin permissions v2.</summary>
    FineGrainedV2 = 3,

    /// <summary>
    /// Standard Admin API with realm-wide <c>manage-users</c> on a shared realm. The media-only
    /// audit is then only a software interlock, not a security boundary.
    /// </summary>
    ManageUsersInterlockOnly = 4
}

/// <summary>
/// Non-secret plugin settings. Jellyfin serves this object verbatim from
/// <c>GET /Plugins/{id}/Configuration</c>, so it must NEVER hold a client secret,
/// an API key or the webhook HMAC secret: those live in
/// <see cref="Storage.SecretStore"/> (<c>secrets.json</c>, mode 0600, or environment variables).
/// </summary>
public class PluginConfiguration : BasePluginConfiguration
{
    // ---------------------------------------------------------------- Keycloak connection

    /// <summary>Gets or sets the public Keycloak base URL users see, e.g. <c>https://auth.example.com</c>.</summary>
    public string KeycloakPublicUrl { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets an optional back-channel base URL (e.g. <c>http://keycloak:8080</c>) used for
    /// discovery, token, JWKS, logout and Admin API calls. Tokens are still validated against
    /// <see cref="KeycloakPublicIssuer"/>.
    /// </summary>
    public string KeycloakInternalUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the realm name.</summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the exact issuer expected in tokens. Blank means
    /// <c>{KeycloakPublicUrl}/realms/{Realm}</c>.
    /// </summary>
    public string KeycloakPublicIssuer { get; set; } = string.Empty;

    /// <summary>Gets or sets the confidential Direct-Access-Grants-only client used for sign-in.</summary>
    public string AuthClientId { get; set; } = "jellyfin-auth";

    /// <summary>Gets or sets the service-account client used for Admin API reads (and scoped mutations).</summary>
    public string BridgeClientId { get; set; } = "jellyfin-bridge";

    /// <summary>Gets or sets the realm role that grants Jellyfin access.</summary>
    public string JellyfinUserRole { get; set; } = "jellyfin-user";

    /// <summary>Gets or sets the realm role that grants Seerr access.</summary>
    public string SeerrUserRole { get; set; } = "seerr-user";

    /// <summary>Gets or sets the group whose membership marks an account as media-only and plugin-managed.</summary>
    public string ManagedGroupName { get; set; } = "jellyfin-managed";

    /// <summary>
    /// Gets or sets the groups a media-only account may belong to. Names without a leading slash
    /// mean top-level groups; subgroups must be listed explicitly by path.
    /// </summary>
    public string[] AllowedMediaGroups { get; set; } = new[] { "jellyfin-managed" };

    /// <summary>Gets or sets additional realm roles treated as media-only (on top of the two roles above).</summary>
    public string[] AllowedMediaRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets the HTTP timeout in seconds for every Keycloak and Seerr call.</summary>
    public int HttpTimeoutSeconds { get; set; } = 15;

    // ---------------------------------------------------------------- Sign-in behaviour

    /// <summary>
    /// Gets or sets a value indicating whether an unknown Keycloak user with the Jellyfin role may be
    /// provisioned on first sign-in. Off by default: unknown names fail locally without any Keycloak call.
    /// </summary>
    public bool AllowJitUserCreation { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a trailing 6-digit TOTP suffix is split off the password.
    /// Off and discouraged: it doubles brute-force counter hits for passwords ending in 6 digits.
    /// </summary>
    public bool EnableTotpSuffix { get; set; }

    /// <summary>Gets or sets the per-username attempt budget inside <see cref="RateLimitWindowSeconds"/>.</summary>
    public int RateLimitPerUsername { get; set; } = 5;

    /// <summary>Gets or sets the per-client-IP attempt budget inside <see cref="RateLimitWindowSeconds"/>.</summary>
    public int RateLimitPerIp { get; set; } = 20;

    /// <summary>Gets or sets the sliding window, in seconds, of the sign-in rate limiter.</summary>
    public int RateLimitWindowSeconds { get; set; } = 300;

    /// <summary>Gets or sets how long, in seconds, a newly provisioned user may receive its first password.</summary>
    public int InitialPasswordWindowSeconds { get; set; } = 60;

    /// <summary>
    /// Gets or sets a value indicating whether a sign-in with a name Jellyfin does not know may be
    /// resolved to a linked account through its Keycloak username or email alias. OFF by default.
    /// </summary>
    public bool AllowUnresolvedAliasLogin { get; set; }

    // ---------------------------------------------------------------- Inbound sync (Keycloak -> Jellyfin)

    /// <summary>
    /// Gets or sets a value indicating whether inbound sync only records the actions it would take.
    /// ON by default on a fresh install.
    /// </summary>
    public bool ShadowMode { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether inbound sync runs at all.</summary>
    public bool EnableInboundSync { get; set; } = true;

    /// <summary>Gets or sets the Admin Events polling interval in seconds.</summary>
    public int AdminEventsPollIntervalSeconds { get; set; } = 30;

    /// <summary>
    /// Gets or sets the gap, in hours, after which missed Admin Events are assumed expired and a full
    /// reconcile is forced.
    /// </summary>
    public int AdminEventsMaxGapHours { get; set; } = 12;

    /// <summary>
    /// Gets or sets a value indicating whether a confirmed Keycloak deletion eventually hard-deletes the
    /// Jellyfin user (after <see cref="DeleteGracePeriodDays"/>). OFF by default: the user stays disabled.
    /// </summary>
    public bool EnableInboundHardDelete { get; set; }

    /// <summary>Gets or sets the grace period in days (0-90) between a confirmed Keycloak deletion and deleting the Jellyfin user.</summary>
    public int DeleteGracePeriodDays { get; set; } = 14;

    /// <summary>Gets or sets the minimum minutes between the two 404 observations required to confirm a deletion.</summary>
    public int NotFoundConfirmationMinutes { get; set; } = 5;

    /// <summary>Gets or sets the most Jellyfin deletions one sync cycle may perform before the circuit breaker trips.</summary>
    public int CircuitBreakerMaxDeletesPerCycle { get; set; } = 1;

    /// <summary>Gets or sets the share of linked users one cycle may disable before the circuit breaker trips.</summary>
    public int CircuitBreakerMaxDisablePercent { get; set; } = 10;

    /// <summary>Gets or sets the floor of the disable threshold (the breaker never trips below this many disables).</summary>
    public int CircuitBreakerMinDisableCount { get; set; } = 2;

    /// <summary>
    /// Gets or sets the circuit breaker's rolling window in minutes: destructive actions applied by any
    /// cycle (full or targeted) within it count toward the limits above.
    /// </summary>
    public int CircuitBreakerWindowMinutes { get; set; } = 60;

    // ---------------------------------------------------------------- Outbound (Jellyfin -> Keycloak)

    /// <summary>Gets or sets how outbound mutations reach Keycloak. Disabled (read-only) by default.</summary>
    public OutboundMutationMode OutboundMode { get; set; } = OutboundMutationMode.Disabled;

    /// <summary>
    /// Gets or sets a value indicating whether the admin acknowledged that with
    /// <see cref="OutboundMutationMode.ManageUsersInterlockOnly"/> the audit is only a software interlock.
    /// </summary>
    public bool AcknowledgeInterlockOnly { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the admin acknowledged that the configured realm is a
    /// dedicated media realm (otherwise <see cref="OutboundMutationMode.DedicatedRealm"/> must be verified
    /// by checking that every realm user is in the managed group).
    /// </summary>
    public bool AcknowledgeDedicatedRealm { get; set; }

    /// <summary>Gets or sets a value indicating whether signed Guard SPI webhooks are accepted.</summary>
    public bool EnableWebhooks { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a user created with Jellyfin's own "Add user" form is
    /// mirrored into Keycloak. Off by default; the plugin's "Create Media User" form is the primary path.
    /// </summary>
    public bool EnableNativeCreateHook { get; set; }

    /// <summary>Gets or sets extra username prefixes the native hooks ignore (ShareLinks' prefix is read automatically).</summary>
    public string[] ExcludedUsernamePrefixes { get; set; } = Array.Empty<string>();

    // ---------------------------------------------------------------- Seerr

    /// <summary>Gets or sets a value indicating whether Seerr access follows the Seerr role.</summary>
    public bool EnableSeerrSync { get; set; }

    /// <summary>Gets or sets the Seerr base URL, e.g. <c>http://seerr:5055</c>.</summary>
    public string SeerrUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the Seerr permission bits granted when the Seerr role is present (32 = REQUEST).</summary>
    public int SeerrDefaultPermissions { get; set; } = 32;

    /// <summary>
    /// Gets or sets a value indicating whether removing the Seerr role deletes the Seerr user (kills its
    /// session immediately but cascades its requests) instead of setting its permissions to 0.
    /// </summary>
    public bool SeerrDeleteOnRoleRemoval { get; set; }
}
