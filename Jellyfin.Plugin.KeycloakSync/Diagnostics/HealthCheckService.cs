using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Diagnostics;

/// <summary>Status of one health check.</summary>
public enum HealthStatus
{
    /// <summary>All good.</summary>
    Pass,

    /// <summary>Works but needs attention.</summary>
    Warn,

    /// <summary>Broken.</summary>
    Fail,

    /// <summary>Not run (missing input or permission).</summary>
    Skip,

    /// <summary>Informational.</summary>
    Info
}

/// <summary>One row of the Health Check Matrix.</summary>
public sealed class HealthCheckItem
{
    /// <summary>Gets or sets the stable id.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the category.</summary>
    public string Category { get; set; } = string.Empty;

    /// <summary>Gets or sets the title.</summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Gets or sets the status.</summary>
    public HealthStatus Status { get; set; }

    /// <summary>Gets or sets the detail (raw Keycloak messages included).</summary>
    public string Detail { get; set; } = string.Empty;

    /// <summary>Gets or sets how to fix it (may contain a kcadm.sh snippet).</summary>
    public string? Remediation { get; set; }
}

/// <summary>Input of a health run.</summary>
public sealed class HealthCheckRequest
{
    /// <summary>Gets or sets an optional test account for the Direct Grant probe.</summary>
    public string? TestUsername { get; set; }

    /// <summary>Gets or sets its password (never stored or logged).</summary>
    public string? TestPassword { get; set; }
}

/// <summary>
/// The one-click Health Check Matrix: OIDC discovery and issuer, JWKS, Direct Grant probe with the
/// raw <c>error_description</c>, required actions and custom SPIs, brute-force lockout, bridge mode
/// and permissions, roles and managed group, inbound sync, Seerr version and login settings,
/// coexisting plugins, and admin isolation. Read-only.
/// </summary>
public sealed class HealthCheckService
{
    /// <summary>Required actions that ship with Keycloak.</summary>
    public static readonly IReadOnlySet<string> BuiltInRequiredActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "CONFIGURE_TOTP", "TERMS_AND_CONDITIONS", "UPDATE_PASSWORD", "UPDATE_PROFILE", "VERIFY_EMAIL", "VERIFY_PROFILE",
        "delete_account", "delete_credential", "update_user_locale", "webauthn-register", "webauthn-register-passwordless",
        "CONFIGURE_RECOVERY_AUTHN_CODES", "UPDATE_EMAIL", "idp_link"
    };

    private readonly OidcDiscoveryService _discovery;
    private readonly JwksJwtValidator _validator;
    private readonly KeycloakTokenService _tokens;
    private readonly KeycloakClientRouter _router;
    private readonly SecretStore _secrets;
    private readonly LinkStore _links;
    private readonly SyncStateStore _state;
    private readonly SeerrSyncClient _seerr;
    private readonly IUserManager _userManager;
    private readonly IApplicationPaths _paths;
    private readonly ILogger<HealthCheckService> _logger;

    /// <summary>Initializes a new instance of the <see cref="HealthCheckService"/> class.</summary>
    /// <param name="discovery">Discovery.</param>
    /// <param name="validator">JWT validator.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="secrets">Secrets.</param>
    /// <param name="links">Links.</param>
    /// <param name="state">Sync state.</param>
    /// <param name="seerr">Seerr client.</param>
    /// <param name="userManager">User manager.</param>
    /// <param name="paths">Application paths.</param>
    /// <param name="logger">Logger.</param>
    public HealthCheckService(
        OidcDiscoveryService discovery,
        JwksJwtValidator validator,
        KeycloakTokenService tokens,
        KeycloakClientRouter router,
        SecretStore secrets,
        LinkStore links,
        SyncStateStore state,
        SeerrSyncClient seerr,
        IUserManager userManager,
        IApplicationPaths paths,
        ILogger<HealthCheckService> logger)
    {
        _discovery = discovery;
        _validator = validator;
        _tokens = tokens;
        _router = router;
        _secrets = secrets;
        _links = links;
        _state = state;
        _seerr = seerr;
        _userManager = userManager;
        _paths = paths;
        _logger = logger;
    }

    /// <summary>Runs every check.</summary>
    /// <param name="request">Optional probe credentials.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The matrix.</returns>
    public async Task<List<HealthCheckItem>> RunAllAsync(HealthCheckRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var config = Plugin.Config;
        var items = new List<HealthCheckItem>();
        _discovery.Invalidate();
        _validator.Invalidate();
        _tokens.Invalidate();
        _router.Invalidate();

        // --- Configuration & secrets
        var configured = !string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) && !string.IsNullOrWhiteSpace(config.Realm);
        items.Add(Item("config", "Setup", "Keycloak URL and realm", configured ? HealthStatus.Pass : HealthStatus.Fail,
            configured ? $"{config.KeycloakPublicUrl} / realm {config.Realm}" + (string.IsNullOrWhiteSpace(config.KeycloakInternalUrl) ? string.Empty : $" (back-channel {config.KeycloakInternalUrl})") : "Set the Keycloak Public URL and Realm in Setup."));
        foreach (var kind in new[] { SecretKind.AuthClientSecret, SecretKind.BridgeClientSecret })
        {
            var status = _secrets.GetStatus(kind);
            items.Add(Item("secret-" + kind, "Setup", kind + " secret", status.IsSet ? HealthStatus.Pass : HealthStatus.Fail,
                status.IsSet ? "Set (" + status.Source + ")." : "Missing. Paste it in Setup or set " + status.EnvironmentVariable + "."));
        }

        if (!configured)
        {
            return items;
        }

        AddTransportItems(config, items);

        // --- OIDC discovery & issuer
        OidcEndpoints? endpoints = null;
        try
        {
            endpoints = await _discovery.GetAsync(true, cancellationToken).ConfigureAwait(false);
            items.Add(Item("oidc", "Keycloak", "OIDC discovery", HealthStatus.Pass, $"Fetched {endpoints.DiscoveryUrl}" + (endpoints.RewrittenToInternal ? "; back-channel endpoints rewritten to the internal URL." : ".")));
            items.Add(Item("issuer", "Keycloak", "Public vs. internal issuer match", endpoints.IssuerMatches ? HealthStatus.Pass : HealthStatus.Fail,
                $"Keycloak advertises '{endpoints.Issuer}', tokens must carry '{endpoints.ExpectedIssuer}'.",
                endpoints.IssuerMatches ? null : "Set KC_HOSTNAME to the full public URL (e.g. https://auth.example.com), or set Keycloak Public Issuer explicitly."));
            if (!endpoints.GrantTypesSupported.Contains("password"))
            {
                items.Add(Item("grant", "Keycloak", "Direct Access Grants", HealthStatus.Warn, "Discovery does not list grant_type=password."));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("oidc", "Keycloak", "OIDC discovery", HealthStatus.Fail, ex.Message, "Check the URLs and that Jellyfin can reach Keycloak."));
            return items;
        }

        try
        {
            var keys = await _validator.RefreshKeysAsync(cancellationToken).ConfigureAwait(false);
            items.Add(Item("jwks", "Keycloak", "JWKS", keys.Count > 0 ? HealthStatus.Pass : HealthStatus.Fail, keys.Count > 0 ? "Signing keys: " + string.Join(", ", keys) : "No signing keys found."));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("jwks", "Keycloak", "JWKS", HealthStatus.Fail, ex.Message));
        }

        // --- Direct grant probe
        await ProbeRopcAsync(request, endpoints, config, items, cancellationToken).ConfigureAwait(false);

        // --- Bridge mode & permissions
        BridgeModeReport? mode = null;
        try
        {
            mode = await _router.DescribeModeAsync(cancellationToken).ConfigureAwait(false);
            var dangerous = mode.DangerousRoles.Count > 0;
            items.Add(Item("bridge-mode", "Bridge", "Bridge mode: " + mode.Label,
                dangerous ? (config.OutboundMode == OutboundMutationMode.DedicatedRealm ? HealthStatus.Warn : HealthStatus.Fail) : HealthStatus.Pass,
                dangerous
                    ? "SECURITY: jellyfin-bridge holds " + string.Join(", ", mode.DangerousRoles) + ". On a shared realm this lets Jellyfin modify EVERY user; the media-only audit is only a software interlock, not a security boundary."
                    : (mode.GuardSpiDetected ? $"Guard SPI {mode.GuardSpiHealth?.Version} detected; mutations are enforced inside Keycloak." : "Read-only service account."),
                dangerous ? "Remove manage-users from jellyfin-bridge and use the Guard SPI, a dedicated media realm, or FGAP v2." : null));
            // The token's role claims are only a hint: PASS requires actual lightweight reads to succeed.
            var claimsOk = mode.MissingReadRoles.Count == 0;
            var probeFailures = claimsOk ? await _router.Standard.ProbeReadEndpointsAsync(cancellationToken).ConfigureAwait(false) : Array.Empty<string>();
            var readOk = claimsOk && probeFailures.Count == 0;
            string readDetail;
            if (readOk)
            {
                readDetail = "Has " + string.Join(", ", KeycloakClientRouter.RequiredReadRoles) + " and live reads (users, groups, clients) succeeded" + (mode.HasViewRealm ? "; view-realm granted." : " (view-realm not granted: some checks below are skipped).");
            }
            else if (claimsOk)
            {
                readDetail = "The token claims the read roles but live reads failed: " + string.Join("; ", probeFailures);
            }
            else
            {
                readDetail = "Missing: " + string.Join(", ", mode.MissingReadRoles);
            }

            items.Add(Item("bridge-roles", "Bridge", "Read permissions", readOk ? HealthStatus.Pass : (mode.GuardSpiDetected ? HealthStatus.Warn : HealthStatus.Fail),
                readDetail,
                readOk ? null : KeycloakExportGenerator.KcadmBridgeRolesSnippet(config, claimsOk ? KeycloakClientRouter.RequiredReadRoles : mode.MissingReadRoles)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("bridge-mode", "Bridge", "Bridge token", HealthStatus.Fail, ex.Message, "Check the jellyfin-bridge secret and that Service Accounts are enabled on the client."));
        }

        if (mode?.GuardSpiProbe is { } probe)
        {
            items.Add(GuardSpiItem(probe, config));
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        items.Add(Item("outbound", "Bridge", "Outbound mutations (create / password sync / delete)", mutator.Available ? (mutator.ServerSideEnforced ? HealthStatus.Pass : HealthStatus.Warn) : HealthStatus.Info, mutator.Reason));

        if (mode is not null && mode.MissingReadRoles.Count < KeycloakClientRouter.RequiredReadRoles.Count)
        {
            await CheckRealmAsync(mode, config, items, cancellationToken).ConfigureAwait(false);
        }

        // --- Inbound sync
        var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
        var channel = mode?.GuardSpiDetected == true && config.EnableWebhooks ? "Guard SPI webhooks (<1 s)" : "Admin Events (~" + config.AdminEventsPollIntervalSeconds + " s)";
        items.Add(Item("inbound", "Sync", "Inbound sync", !config.EnableInboundSync ? HealthStatus.Warn : (state.LastAdminEventsError is null ? HealthStatus.Pass : HealthStatus.Warn),
            $"{(config.ShadowMode ? "SHADOW MODE (preview only)" : "ENFORCE")} · {channel} + reconcile every 15 min · last poll {Fmt(state.LastAdminEventsPollUtc)} · last reconcile {Fmt(state.LastReconcileUtc)}"
            + (state.LastAdminEventsError is null ? string.Empty : " · last error: " + state.LastAdminEventsError)
            + (state.LastWebhookUtc is null ? string.Empty : " · last webhook " + Fmt(state.LastWebhookUtc))));
        if (state.CircuitBreaker.Tripped)
        {
            items.Add(Item("breaker", "Sync", "Circuit breaker", HealthStatus.Fail, "Tripped: " + state.CircuitBreaker.Reason, "Review the halted actions in Users and approve or fix Keycloak."));
        }

        if (config.EnableWebhooks)
        {
            var webhook = _secrets.GetStatus(SecretKind.WebhookHmacSecret);
            items.Add(Item("webhook", "Sync", "Webhook HMAC secret", webhook.IsSet ? HealthStatus.Pass : HealthStatus.Fail, webhook.IsSet ? "Set (" + webhook.Source + ")." : "Webhooks are on but no secret is set."));
        }

        // --- Seerr
        await CheckSeerrAsync(config, items, cancellationToken).ConfigureAwait(false);

        // --- Coexisting plugins & admin isolation
        CheckPlugins(items);
        CheckAdminIsolation(items);

        if (config.EnableTotpSuffix)
        {
            items.Add(Item("totp", "Sign-in", "TOTP suffix", HealthStatus.Warn, "On: passwords ending in 6 digits are split into password + code. Discouraged."));
        }

        if (config.AllowJitUserCreation)
        {
            items.Add(Item("jit", "Sign-in", "JIT user creation", HealthStatus.Warn, "On: unknown names reach Keycloak (counting toward its brute-force lockout)."));
        }

        return items;
    }

    /// <summary>Renders the Guard SPI probe: status, the listener / admin-event / webhook flags and policy mismatches.</summary>
    /// <param name="probe">The probe.</param>
    /// <param name="config">The configuration.</param>
    /// <returns>The item.</returns>
    internal static HealthCheckItem GuardSpiItem(GuardSpiProbeResult probe, PluginConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(probe);
        ArgumentNullException.ThrowIfNull(config);
        const string Title = "Guard SPI (media-bridge)";
        switch (probe.Status)
        {
            case GuardSpiProbeStatus.Absent:
                return Item("guard-spi", "Bridge", Title, config.OutboundMode == OutboundMutationMode.GuardSpi ? HealthStatus.Fail : HealthStatus.Info,
                    "Not installed (HTTP 404 on /realms/" + config.Realm + "/media-bridge/health).");
            case GuardSpiProbeStatus.Unauthorized:
                return Item("guard-spi", "Bridge", Title, HealthStatus.Fail,
                    $"Installed but refused jellyfin-bridge (HTTP {probe.HttpStatus}): {probe.Detail}",
                    "Check MEDIA_BRIDGE_CLIENT_ID on Keycloak matches the bridge client id '" + config.BridgeClientId + "'.");
            case GuardSpiProbeStatus.Unhealthy:
            case GuardSpiProbeStatus.Unreachable:
                return Item("guard-spi", "Bridge", Title, HealthStatus.Fail, $"{probe.Status} (HTTP {probe.HttpStatus?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "-"}): {probe.Detail}. Writes are refused until it is healthy.");
        }

        var h = probe.Health;
        if (h is null)
        {
            return Item("guard-spi", "Bridge", Title, HealthStatus.Fail, "Healthy status without a health payload; treated as unavailable.");
        }

        var warnings = new List<string>();
        if (!h.ManagedGroupExists)
        {
            warnings.Add("managed group '" + h.ManagedGroup + "' does not exist");
        }

        if (!h.ListenerEnabled)
        {
            warnings.Add("the media-bridge event listener is not enabled on the realm (no webhooks)");
        }

        if (!h.AdminEventsEnabled)
        {
            warnings.Add("realm admin events are off (admin-console changes reach Jellyfin only through the reconcile)");
        }

        if (config.EnableWebhooks && !h.WebhookConfigured)
        {
            warnings.Add("webhooks are on in Jellyfin but MEDIA_BRIDGE_WEBHOOK_URL/SECRET are not set on Keycloak");
        }

        var detail = $"v{h.Version}, realm {h.Realm}, client {h.ClientId}, group {h.ManagedGroup} ({(h.ManagedGroupExists ? "exists" : "MISSING")}), "
            + $"allowed roles [{string.Join(", ", h.AllowedRoles)}], allowed groups [{string.Join(", ", h.AllowedGroups)}], "
            + $"listener {(h.ListenerEnabled ? "on" : "OFF")}, admin events {(h.AdminEventsEnabled ? "on" : "OFF")}, webhook {(h.WebhookConfigured ? "configured" : "not configured")}.";
        if (probe.PolicyMismatches.Count > 0)
        {
            return Item("guard-spi", "Bridge", Title, HealthStatus.Fail,
                detail + " POLICY MISMATCH (writes refused): " + string.Join("; ", probe.PolicyMismatches) + (warnings.Count > 0 ? ". Also: " + string.Join("; ", warnings) : string.Empty),
                "Align the plugin's realm, bridge client, managed group and roles with the SPI's MEDIA_BRIDGE_* settings.");
        }

        return Item("guard-spi", "Bridge", Title, warnings.Count == 0 ? HealthStatus.Pass : HealthStatus.Warn,
            detail + (warnings.Count > 0 ? " Attention: " + string.Join("; ", warnings) + "." : string.Empty));
    }

    private static string Fmt(DateTime? time) => time is null ? "never" : time.Value.ToString("u", System.Globalization.CultureInfo.InvariantCulture);

    private static HealthCheckItem Item(string id, string category, string title, HealthStatus status, string detail, string? remediation = null)
        => new() { Id = id, Category = category, Title = title, Status = status, Detail = detail, Remediation = remediation };

    /// <summary>
    /// Whether a host is only reachable inside a private network (loopback, RFC 1918 / ULA / link-local
    /// addresses, or a single-label name such as a Docker service).
    /// </summary>
    /// <param name="host">The host.</param>
    /// <returns>Whether it looks private.</returns>
    internal static bool IsPrivateHost(string host)
    {
        if (string.IsNullOrEmpty(host))
        {
            return false;
        }

        if (System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (System.Net.IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6UniqueLocal)
            {
                return true;
            }

            if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                return false;
            }

            var b = ip.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }

        return !host.Contains('.', StringComparison.Ordinal)
            || host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase);
    }

    // Passwords (Direct Grants), client secrets and the Seerr API key travel on these connections.
    private static void AddTransportItems(PluginConfiguration config, List<HealthCheckItem> items)
    {
        var endpoints = new List<(string Id, string Title, string? Url)>
        {
            ("transport-public", "Keycloak public URL", config.KeycloakPublicUrl),
            ("transport-internal", "Keycloak back-channel URL", config.KeycloakInternalUrl)
        };
        if (config.EnableSeerrSync)
        {
            endpoints.Add(("transport-seerr", "Seerr URL", config.SeerrUrl));
        }

        foreach (var (id, title, url) in endpoints)
        {
            if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
                || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var usedForCalls = id != "transport-public" || string.IsNullOrWhiteSpace(config.KeycloakInternalUrl);
            if (!usedForCalls)
            {
                // Only the issuer/links use it; users' browsers should still get HTTPS.
                items.Add(Item(id, "Security", title + " uses HTTP", HealthStatus.Warn, uri.Host + " is plain HTTP; account links and the issuer advertised to users are unencrypted.", "Serve Keycloak over HTTPS publicly."));
                continue;
            }

            items.Add(IsPrivateHost(uri.Host)
                ? Item(id, "Security", title + " uses HTTP (private network)", HealthStatus.Info, uri.Host + " is plain HTTP on what looks like a private network. Passwords and secrets cross it unencrypted; keep that network trusted.")
                : Item(id, "Security", title + " uses HTTP", HealthStatus.Warn, uri.Host + " is plain HTTP on a routable host: users' passwords, client secrets and API keys are sent unencrypted.", "Use an https:// URL, or a private back-channel URL (e.g. a Docker network)."));
        }
    }

    private async Task ProbeRopcAsync(HealthCheckRequest request, OidcEndpoints endpoints, PluginConfiguration config, List<HealthCheckItem> items, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.TestUsername) || string.IsNullOrEmpty(request.TestPassword))
        {
            items.Add(Item("ropc", "Sign-in", "jellyfin-auth Direct Grant probe", HealthStatus.Skip, "Enter a test account to probe (one failed attempt counts toward Keycloak's brute-force lockout)."));
            return;
        }

        try
        {
            var result = await _tokens.PasswordGrantAsync(request.TestUsername.Trim(), request.TestPassword, null, cancellationToken).ConfigureAwait(false);
            try
            {
                if (!result.Success || result.AccessToken is null)
                {
                    var notSetUp = (result.ErrorDescription ?? string.Empty).Contains("not fully set up", StringComparison.OrdinalIgnoreCase);
                    items.Add(Item("ropc", "Sign-in", "jellyfin-auth Direct Grant probe", HealthStatus.Fail,
                        $"HTTP {result.StatusCode}: {result.Error} — \"{result.ErrorDescription}\"",
                        notSetUp ? "A required action blocks Direct Grants. Check pending required actions of the user and custom required-action SPIs that trigger on every flow." : null));
                    return;
                }

                var validation = await _validator.ValidateAsync(result.AccessToken, new JwtValidationParameters { ExpectedIssuer = endpoints.ExpectedIssuer, ExpectedAuthorizedParty = config.AuthClientId }, cancellationToken).ConfigureAwait(false);
                var hasRole = validation.RealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
                items.Add(Item("ropc", "Sign-in", "jellyfin-auth Direct Grant probe",
                    validation.IsValid && hasRole ? HealthStatus.Pass : HealthStatus.Warn,
                    validation.IsValid
                        ? $"Token valid ({validation.Algorithm}, sub {validation.Subject}); '{config.JellyfinUserRole}' {(hasRole ? "present" : "MISSING from realm_access (check the 'roles' client scope)")}; session revoked."
                        : "Token issued but rejected: " + validation.Error));
            }
            finally
            {
                await _tokens.LogoutAsync(result, "health probe for " + request.TestUsername.Trim(), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("ropc", "Sign-in", "jellyfin-auth Direct Grant probe", HealthStatus.Fail, ex.Message));
        }
    }

    private async Task CheckRealmAsync(BridgeModeReport mode, PluginConfiguration config, List<HealthCheckItem> items, CancellationToken cancellationToken)
    {
        var reader = _router.Standard;

        // Required actions (realm-wide) and on linked users.
        if (mode.HasViewRealm)
        {
            try
            {
                var actions = await reader.GetRequiredActionsAsync(cancellationToken).ConfigureAwait(false);
                var custom = actions.Where(a => a.Enabled && !BuiltInRequiredActions.Contains(a.Alias)).ToList();
                var defaults = actions.Where(a => a.Enabled && a.DefaultAction).ToList();
                var status = custom.Count > 0 || defaults.Count > 0 ? HealthStatus.Warn : HealthStatus.Pass;
                items.Add(Item("required-actions", "Keycloak", "Required actions & custom SPIs", status,
                    (custom.Count > 0 ? "Custom required actions enabled: " + string.Join(", ", custom.Select(a => a.Alias)) + ". If one triggers on every flow, Direct Grants fail with \"Account is not fully set up\". " : "No custom required actions. ")
                    + (defaults.Count > 0 ? "Default actions added to new users: " + string.Join(", ", defaults.Select(a => a.Alias)) + "." : string.Empty),
                    custom.Count > 0 ? "Make custom required actions skip non-browser (grant_type=password) requests, then run the Direct Grant probe." : null));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                items.Add(Item("required-actions", "Keycloak", "Required actions & custom SPIs", HealthStatus.Warn, "Lookup failed: " + ex.Message));
            }

            try
            {
                var realm = await reader.GetRealmAsync(cancellationToken).ConfigureAwait(false);
                var permanent = realm.BruteForceProtected == true && realm.PermanentLockout == true;
                items.Add(Item("bruteforce", "Keycloak", "Brute-force lockout", permanent ? HealthStatus.Warn : HealthStatus.Pass,
                    realm.BruteForceProtected == true
                        ? $"Brute-force detection on (failure factor {realm.FailureFactor}); permanent lockout {(permanent ? "ON: a few bad TV sign-ins can lock an account for good" : "off")}."
                        : "Brute-force detection off.",
                    permanent ? "Prefer temporary lockouts; the plugin also rate-limits per username and IP." : null));
                items.Add(Item("admin-events", "Sync", "Admin Events stored", realm.AdminEventsEnabled == true ? HealthStatus.Pass : HealthStatus.Warn,
                    realm.AdminEventsEnabled == true ? "Admin events are saved." : "Admin events are not saved: changes are only picked up by the 15-minute reconcile.",
                    realm.AdminEventsEnabled == true ? null : "Realm Settings > Events > Admin events settings > Save events: ON."));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                items.Add(Item("bruteforce", "Keycloak", "Brute-force lockout", HealthStatus.Warn, "Lookup failed: " + ex.Message));
                items.Add(Item("admin-events", "Sync", "Admin Events stored", HealthStatus.Warn, "Unknown (realm lookup failed): " + ex.Message));
            }

            foreach (var role in new[] { config.JellyfinUserRole, config.SeerrUserRole })
            {
                try
                {
                    var found = await reader.GetRealmRoleAsync(role, cancellationToken).ConfigureAwait(false);
                    items.Add(Item("role-" + role, "Keycloak", "Realm role " + role, found is not null ? HealthStatus.Pass : HealthStatus.Fail,
                        found is not null ? "Present." : "Missing.", found is not null ? null : KeycloakExportGenerator.KcadmRoleSnippet(config, role)));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    items.Add(Item("role-" + role, "Keycloak", "Realm role " + role, HealthStatus.Fail, "Lookup failed: " + ex.Message));
                }
            }
        }
        else
        {
            items.Add(Item("view-realm", "Keycloak", "Realm inspection", HealthStatus.Skip, "Grant the optional view-realm role to check required actions, brute-force settings, roles and admin-event storage."));
        }

        var linkedSubs = _links.All.Select(l => l.KeycloakSub).ToHashSet(StringComparer.Ordinal);
        try
        {
            // With a healthy Guard SPI, the SPI's own managed-members listing is the source of truth.
            if (mode.GuardSpiProbe is { CanRouteReads: true, Health: { } health })
            {
                if (!health.ManagedGroupExists)
                {
                    items.Add(Item("group", "Keycloak", "Managed group " + health.ManagedGroup, HealthStatus.Fail, "Missing (reported by the Guard SPI).", KeycloakExportGenerator.KcadmGroupSnippet(config)));
                }
                else
                {
                    var verdicts = await _router.GuardSpi.ListManagedMembersAsync(cancellationToken).ConfigureAwait(false);
                    var memberSubs = verdicts.Where(v => v.InManagedGroup).Select(v => v.User.Id).ToHashSet(StringComparer.Ordinal);
                    var linkedMembers = linkedSubs.Count(memberSubs.Contains);
                    items.Add(Item("group", "Keycloak", "Managed group " + health.ManagedGroup, linkedMembers == linkedSubs.Count ? HealthStatus.Pass : HealthStatus.Info,
                        $"Present with {memberSubs.Count} member(s) (Guard SPI); {linkedMembers} of {linkedSubs.Count} linked users are members (non-members are never eligible for outbound mutations)."));
                }
            }
            else
            {
                var group = await reader.FindGroupAsync(config.ManagedGroupName, cancellationToken).ConfigureAwait(false);
                if (group is null)
                {
                    items.Add(Item("group", "Keycloak", "Managed group " + config.ManagedGroupName, HealthStatus.Fail, "Missing.", KeycloakExportGenerator.KcadmGroupSnippet(config)));
                }
                else
                {
                    var members = await reader.GetGroupMembersAsync(group.Id, cancellationToken).ConfigureAwait(false);
                    var linkedNotMember = linkedSubs.Count(s => members.All(m => m.Id != s));
                    items.Add(Item("group", "Keycloak", "Managed group " + config.ManagedGroupName, linkedNotMember == 0 ? HealthStatus.Pass : HealthStatus.Info,
                        $"Present with {members.Count} member(s); {linkedSubs.Count - linkedNotMember} of {linkedSubs.Count} linked users are members (non-members are never eligible for outbound mutations)."));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("group", "Keycloak", "Managed group " + config.ManagedGroupName, HealthStatus.Fail, "Lookup failed: " + ex.Message));
        }

        var pending = new List<string>();
        var failed = new List<string>();
        var all = _links.All;
        foreach (var link in all.Take(200))
        {
            try
            {
                var lookup = await reader.LookupUserAsync(link.KeycloakSub, cancellationToken).ConfigureAwait(false);
                if (lookup.User?.RequiredActions is { Count: > 0 } ra)
                {
                    pending.Add($"{lookup.User.Username}: {string.Join(", ", ra)}");
                }
                else if (lookup.User is null && lookup.Status != KeycloakLookupStatus.UserNotFound)
                {
                    failed.Add(string.IsNullOrEmpty(link.KeycloakUsername) ? link.KeycloakSub : link.KeycloakUsername);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "KeycloakSync: required-action check failed for {Sub}.", link.KeycloakSub);
                failed.Add(string.IsNullOrEmpty(link.KeycloakUsername) ? link.KeycloakSub : link.KeycloakUsername);
            }
        }

        var detail = pending.Count == 0 ? "None." : "These users cannot sign in from TV/mobile apps until they finish them in the browser: " + string.Join("; ", pending) + ".";
        if (failed.Count > 0)
        {
            detail += $" Lookup failed for {failed.Count} user(s): " + string.Join(", ", failed.Take(20)) + ".";
        }

        if (all.Count > 200)
        {
            detail += $" Only the first 200 of {all.Count} linked users were checked.";
        }

        items.Add(Item("user-required-actions", "Keycloak", "Linked users with pending required actions",
            failed.Count > 0 ? (failed.Count == Math.Min(all.Count, 200) ? HealthStatus.Fail : HealthStatus.Warn) : (pending.Count == 0 ? HealthStatus.Pass : HealthStatus.Warn),
            detail));
    }

    private async Task CheckSeerrAsync(PluginConfiguration config, List<HealthCheckItem> items, CancellationToken cancellationToken)
    {
        if (!config.EnableSeerrSync)
        {
            items.Add(Item("seerr", "Seerr", "Seerr integration", HealthStatus.Info, "Off."));
            return;
        }

        if (!_seerr.IsConfigured)
        {
            items.Add(Item("seerr", "Seerr", "Seerr integration", HealthStatus.Fail, "On, but the URL or API key is missing."));
            return;
        }

        try
        {
            var audit = await _seerr.AuditAsync(cancellationToken).ConfigureAwait(false);
            items.Add(Item("seerr", "Seerr", "Seerr version", audit.VersionTested ? HealthStatus.Pass : HealthStatus.Warn,
                $"Seerr {audit.Version}" + (audit.VersionTested ? " (tested range 3.4.x-3.x)." : " is outside the tested 3.4.x-3.x range; verify sync behaviour.")));
            var risky = audit.LocalLogin == true || audit.NewPlexLogin == true;
            items.Add(Item("seerr-login", "Seerr", "Seerr login settings", risky ? HealthStatus.Warn : HealthStatus.Pass,
                $"localLogin: {audit.LocalLogin?.ToString() ?? "?"}, newPlexLogin: {audit.NewPlexLogin?.ToString() ?? "?"}."
                + (risky ? " A revoked user (permissions 0) keeps an existing 30-day session and could set a local password or sign in another way." : string.Empty),
                risky ? "In Seerr: Settings > Users > turn off Local Sign-In and New Plex Sign-In." : null));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            items.Add(Item("seerr", "Seerr", "Seerr connectivity", HealthStatus.Fail, ex.Message));
        }
    }

    private void CheckPlugins(List<HealthCheckItem> items)
    {
        var configDir = _paths.PluginConfigurationsPath;
        var shareLinks = File.Exists(Path.Combine(configDir, "Jellyfin.Plugin.ShareLinks.xml"));
        items.Add(Item("sharelinks", "Plugins", "ShareLinks coexistence", HealthStatus.Info,
            shareLinks
                ? $"ShareLinks detected; its guest prefix '{JellyfinUserEventConsumer.ReadShareLinksPrefix(configDir)}' is excluded from the native hooks."
                : "ShareLinks not detected (default prefix 'share-' still excluded)."));

        var legacy = new List<string>();
        try
        {
            if (Directory.Exists(_paths.PluginsPath))
            {
                legacy.AddRange(Directory.GetDirectories(_paths.PluginsPath)
                    .Select(p => Path.GetFileName(p))
                    .Where(n => n is not null && (n.StartsWith("SSO", StringComparison.OrdinalIgnoreCase) || n.StartsWith("LDAP", StringComparison.OrdinalIgnoreCase)))
                    .Select(n => "plugin folder " + n));
            }

            if (Directory.Exists(configDir))
            {
                legacy.AddRange(Directory.GetFiles(configDir, "*.xml")
                    .Select(p => Path.GetFileName(p))
                    .Where(n => n is not null && (n.Contains("SSO", StringComparison.OrdinalIgnoreCase) || n.Contains("LDAP", StringComparison.OrdinalIgnoreCase)))
                    .Select(n => "config " + n));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogDebug(ex, "KeycloakSync: plugin folder scan failed.");
        }

        var providers = _userManager.GetAuthenticationProviders().Select(p => p.Name).Where(n => n is not null && (n.Contains("SSO", StringComparison.OrdinalIgnoreCase) || n.Contains("LDAP", StringComparison.OrdinalIgnoreCase))).ToList();
        legacy.AddRange(providers.Select(p => "active provider " + p));
        items.Add(Item("legacy-auth", "Plugins", "Legacy SSO-Auth / LDAP-Auth", legacy.Count == 0 ? HealthStatus.Pass : HealthStatus.Warn,
            legacy.Count == 0 ? "None found." : "Found: " + string.Join(", ", legacy) + ".",
            legacy.Count == 0 ? null : "Remove stale SSO/LDAP plugins and their configs so they cannot claim users."));
    }

    private void CheckAdminIsolation(List<HealthCheckItem> items)
    {
        var users = _userManager.GetUsers().ToList();
        var adminsOnKeycloak = users.Where(u => u.HasPermission(PermissionKind.IsAdministrator)
            && string.Equals(u.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal)).Select(u => u.Username).ToList();
        var unlinkedOnKeycloak = users.Where(u => string.Equals(u.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal)
            && _links.GetByJellyfinUserId(u.Id) is null).Select(u => u.Username).ToList();
        var localAdmins = users.Count(u => u.HasPermission(PermissionKind.IsAdministrator) && !u.HasPermission(PermissionKind.IsDisabled)
            && !string.Equals(u.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal));

        items.Add(Item("admin-isolation", "Jellyfin", "Admin break-glass protection", localAdmins > 0 ? HealthStatus.Pass : HealthStatus.Fail,
            localAdmins > 0
                ? (adminsOnKeycloak.Count == 0
                    ? $"{localAdmins} enabled administrator(s) on local sign-in (break-glass)."
                    : $"{localAdmins} enabled local break-glass administrator(s); {adminsOnKeycloak.Count} linked administrator(s) on Keycloak sign-in ({string.Join(", ", adminsOnKeycloak)}) — auto-disable, auto-delete and outbound writes stay blocked.")
                : "No enabled local break-glass administrator remains! Administrators on Keycloak sign-in: " + (adminsOnKeycloak.Count == 0 ? "none" : string.Join(", ", adminsOnKeycloak)),
            localAdmins > 0 ? null : "Create or enable a local administrator, or switch one administrator back to local sign-in in Users & Sync so a Keycloak outage cannot lock you out."));
        if (unlinkedOnKeycloak.Count > 0)
        {
            items.Add(Item("unlinked", "Jellyfin", "Users on Keycloak sign-in without a link", HealthStatus.Warn,
                string.Join(", ", unlinkedOnKeycloak) + " cannot sign in.", "Link them or switch them back to local sign-in."));
        }
    }
}
