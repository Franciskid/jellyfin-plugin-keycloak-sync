using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Net.Mime;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Diagnostics;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Common.Api;
using MediaBrowser.Controller.Library;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace Jellyfin.Plugin.KeycloakSync.Api;

/// <summary>Secret write request.</summary>
public sealed class SecretUpdateRequest
{
    /// <summary>Gets or sets the secret kind (AuthClientSecret, BridgeClientSecret, SeerrApiKey, WebhookHmacSecret).</summary>
    [Required]
    public string Kind { get; set; } = string.Empty;

    /// <summary>Gets or sets the value; blank clears the file copy.</summary>
    public string? Value { get; set; }
}

/// <summary>A typed confirmation for destructive actions.</summary>
public sealed class ConfirmRequest
{
    /// <summary>Gets or sets the confirmation phrase.</summary>
    public string? Confirm { get; set; }

    /// <summary>Gets or sets the plan hash being approved (circuit breaker only); it must match the halted plan.</summary>
    public string? PlanHash { get; set; }
}

/// <summary>Link request.</summary>
public sealed class LinkRequest
{
    /// <summary>Gets or sets the Keycloak id, username or email.</summary>
    [Required]
    public string Keycloak { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the exact Keycloak id picked in the dashboard, when known. It is always resolved by
    /// an exact <c>sub</c> lookup first (also for non-GUID opaque ids), never by a fuzzy search.
    /// </summary>
    public string? KeycloakSub { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether to grant the configured Jellyfin access role directly in
    /// Keycloak after linking when the Guard SPI supports it (default true).
    /// </summary>
    public bool GrantJellyfinRole { get; set; } = true;
}

/// <summary>Request to grant or revoke allowlisted media roles directly in Keycloak.</summary>
public sealed class MediaRolesRequest
{
    /// <summary>Gets or sets media role names to grant.</summary>
    public List<string>? Grant { get; set; }

    /// <summary>Gets or sets media role names to revoke.</summary>
    public List<string>? Revoke { get; set; }
}

/// <summary>Provider switch request.</summary>
public sealed class ProviderSwitchRequest
{
    /// <summary>Gets or sets a value indicating whether the target is Keycloak (false = local).</summary>
    public bool ToKeycloak { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a switch to local sign-in keeps the user's own Jellyfin
    /// password from before linking (when it is still stored) instead of setting a random one.
    /// </summary>
    public bool RestorePreviousPassword { get; set; }
}

/// <summary>Unlink options.</summary>
public sealed class UnlinkRequest
{
    /// <summary>
    /// Gets or sets a value indicating whether the user keeps their own Jellyfin password from before
    /// linking (when it is still stored) instead of getting a random one.
    /// </summary>
    public bool RestorePreviousPassword { get; set; }
}

/// <summary>Per-user flag update.</summary>
public sealed class LinkFlagsRequest
{
    /// <summary>Gets or sets the password sync switch.</summary>
    public bool? AllowPasswordSyncToKeycloak { get; set; }

    /// <summary>Gets or sets the Keycloak delete switch.</summary>
    public bool? AllowKeycloakDelete { get; set; }

    /// <summary>Gets or sets the per-account inbound status sync switch.</summary>
    public bool? SyncStatusFromKeycloak { get; set; }

    /// <summary>
    /// Gets or sets the typed confirmation. Turning <see cref="AllowKeycloakDelete"/> on requires
    /// <see cref="KeycloakSyncAdminController.KeycloakDeletePhrase"/>.
    /// </summary>
    public string? Confirm { get; set; }
}

/// <summary>One row of the user matrix.</summary>
public sealed class UserMatrixRow
{
    /// <summary>Gets or sets the Jellyfin id.</summary>
    public Guid JellyfinUserId { get; set; }

    /// <summary>Gets or sets the username.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the user is an administrator.</summary>
    public bool IsAdministrator { get; set; }

    /// <summary>Gets or sets the provider label (Keycloak, Local, Other).</summary>
    public string Provider { get; set; } = string.Empty;

    /// <summary>Gets or sets the raw provider id.</summary>
    public string? ProviderId { get; set; }

    /// <summary>Gets or sets the status (Active, Disabled by Plugin, Disabled, Locked by Jellyfin).</summary>
    public string Status { get; set; } = string.Empty;

    /// <summary>Gets or sets the link, when any.</summary>
    public LinkRecord? Link { get; set; }

    /// <summary>Gets or sets the eligibility badge (Media-only, Protected, Unknown, Not linked).</summary>
    public string Eligibility { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether this user may currently be linked or switched to Keycloak sign-in.</summary>
    public bool CanLinkToKeycloak { get; set; } = true;

    /// <summary>Gets or sets why linking or switching to Keycloak is blocked, if any.</summary>
    public string? CannotLinkReason { get; set; }

    /// <summary>Gets or sets a value indicating whether this Jellyfin user has a PBKDF2 password hash that can be migrated to Keycloak.</summary>
    public bool HasMigratablePassword { get; set; }

    /// <summary>Gets or sets a value indicating whether automatic status sync from Keycloak is active for this user.</summary>
    public bool SyncStatusEnabled { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether switching this linked user back to local sign-in can give
    /// them back their own Jellyfin password from before linking.
    /// </summary>
    public bool CanRestoreLocalPassword { get; set; }
}

/// <summary>An unlinked Jellyfin user whose username matches an existing unlinked Keycloak account.</summary>
public sealed class SuggestedMatchRow
{
    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Jellyfin username.</summary>
    public string JellyfinUsername { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the Jellyfin user is an administrator.</summary>
    public bool IsAdministrator { get; set; }

    /// <summary>Gets or sets a value indicating whether this user may currently be linked to Keycloak.</summary>
    public bool CanLink { get; set; } = true;

    /// <summary>Gets or sets why linking is blocked, if any.</summary>
    public string? CannotLinkReason { get; set; }

    /// <summary>Gets or sets the matching Keycloak user id (<c>sub</c>).</summary>
    public string KeycloakSub { get; set; } = string.Empty;

    /// <summary>Gets or sets the matching Keycloak username.</summary>
    public string KeycloakUsername { get; set; } = string.Empty;

    /// <summary>Gets or sets the matching Keycloak email.</summary>
    public string? KeycloakEmail { get; set; }

    /// <summary>Gets or sets a value indicating whether the Keycloak user is enabled.</summary>
    public bool KeycloakEnabled { get; set; }

    /// <summary>Gets or sets whether the Keycloak user holds the Jellyfin access role (null when unknown).</summary>
    public bool? HasJellyfinRole { get; set; }

    /// <summary>Gets or sets whether the Keycloak user holds the Seerr access role (null when unknown).</summary>
    public bool? HasSeerrRole { get; set; }

    /// <summary>Gets or sets any pending required actions in Keycloak.</summary>
    public List<string> PendingRequiredActions { get; set; } = new();

    /// <summary>Gets or sets the eligibility badge (<c>Media-only</c>, <c>Protected</c>, <c>Unknown</c>).</summary>
    public string Eligibility { get; set; } = "Unknown";

    /// <summary>Gets or sets a value indicating whether the Keycloak account is ready for immediate sign-in.</summary>
    public bool ReadyToSignIn { get; set; }

    /// <summary>Gets or sets human-readable warnings when the Keycloak account is not yet ready for sign-in.</summary>
    public List<string> Warnings { get; set; } = new();
}

/// <summary>
/// Administrator API for the dashboard. Every endpoint requires an elevated (administrator)
/// session; secrets are write-only (only their status is ever returned).
/// </summary>
[ApiController]
[Route("KeycloakSync")]
[Authorize(Policy = Policies.RequiresElevation)]
[Produces(MediaTypeNames.Application.Json)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class KeycloakSyncAdminController : ControllerBase
{
    /// <summary>Phrase that must be typed to switch to enforce mode.</summary>
    public const string EnforcePhrase = "ENFORCE";

    /// <summary>Phrase that must be typed to revert every user to local sign-in.</summary>
    public const string RevertPhrase = "REVERT ALL";

    /// <summary>Phrase that must be typed to run the disposable smoke test.</summary>
    public const string SmokePhrase = "RUN SMOKE TEST";

    /// <summary>Phrase that must be typed to approve a tripped circuit breaker.</summary>
    public const string ApprovePhrase = "APPROVE";

    /// <summary>Phrase that must be typed to let a Jellyfin delete also delete the Keycloak account.</summary>
    public const string KeycloakDeletePhrase = "DELETE IN KEYCLOAK";

    private readonly IUserManager _userManager;
    private readonly SecretStore _secrets;
    private readonly LinkStore _links;
    private readonly SyncStateStore _state;
    private readonly AuditLogStore _audit;
    private readonly OidcDiscoveryService _discovery;
    private readonly KeycloakTokenService _tokens;
    private readonly JwksJwtValidator _validator;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly StandardKeycloakAdminClient _standard;
    private readonly UserMutationService _mutations;
    private readonly MediaUserProvisioningService _provisioning;
    private readonly InboundSyncService _inbound;
    private readonly HealthCheckService _health;
    private readonly DryRunSimulatorService _dryRun;
    private readonly SmokeTestService _smoke;
    private readonly KeycloakSyncPaths _paths;

    /// <summary>Initializes a new instance of the <see cref="KeycloakSyncAdminController"/> class.</summary>
    /// <param name="userManager">User manager.</param>
    /// <param name="secrets">Secrets.</param>
    /// <param name="links">Links.</param>
    /// <param name="state">Sync state.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="tokens">Tokens.</param>
    /// <param name="validator">JWT validator.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="standard">Standard admin client.</param>
    /// <param name="mutations">Mutations.</param>
    /// <param name="provisioning">Provisioning.</param>
    /// <param name="inbound">Inbound sync.</param>
    /// <param name="health">Health check.</param>
    /// <param name="dryRun">Dry-run simulator.</param>
    /// <param name="smoke">Smoke test.</param>
    /// <param name="paths">Plugin paths.</param>
    public KeycloakSyncAdminController(
        IUserManager userManager,
        SecretStore secrets,
        LinkStore links,
        SyncStateStore state,
        AuditLogStore audit,
        OidcDiscoveryService discovery,
        KeycloakTokenService tokens,
        JwksJwtValidator validator,
        KeycloakClientRouter router,
        MutationGuardEvaluator guard,
        StandardKeycloakAdminClient standard,
        UserMutationService mutations,
        MediaUserProvisioningService provisioning,
        InboundSyncService inbound,
        HealthCheckService health,
        DryRunSimulatorService dryRun,
        SmokeTestService smoke,
        KeycloakSyncPaths paths)
    {
        _userManager = userManager;
        _secrets = secrets;
        _links = links;
        _state = state;
        _audit = audit;
        _discovery = discovery;
        _tokens = tokens;
        _validator = validator;
        _router = router;
        _guard = guard;
        _standard = standard;
        _mutations = mutations;
        _provisioning = provisioning;
        _inbound = inbound;
        _health = health;
        _dryRun = dryRun;
        _smoke = smoke;
        _paths = paths;
    }

    /// <summary>Overall status for the dashboard header.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The status.</returns>
    [HttpGet("Status")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult> GetStatus(CancellationToken cancellationToken)
    {
        NoStore();
        var config = Plugin.Config;
        var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
        var users = _userManager.GetUsers().ToList();
        var outboundAvailable = false;
        var supportsMediaRoles = false;
        var supportsPasswordHashImport = false;
        try
        {
            var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
            outboundAvailable = mutator.Available;
            supportsMediaRoles = mutator.Available && mutator.HasCapability("media-roles");
            supportsPasswordHashImport = mutator.Available && mutator.HasCapability("password-hash-import");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _ = ex;
        }

        var publicUrl = HttpHelpers.TrimSlash(config.KeycloakPublicUrl);
        var realm = (config.Realm ?? string.Empty).Trim();
        var keycloakAdminUsersBaseUrl = !string.IsNullOrEmpty(publicUrl) && !string.IsNullOrEmpty(realm)
            ? publicUrl + "/admin/master/console/#/" + Uri.EscapeDataString(realm) + "/users"
            : null;

        return Ok(new
        {
            version = Plugin.PluginVersion,
            configured = !string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) && !string.IsNullOrWhiteSpace(config.Realm),
            shadowMode = config.ShadowMode,
            outboundMode = config.OutboundMode.ToString(),
            outboundAvailable,
            supportsMediaRoles,
            supportsPasswordHashImport,
            jellyfinUserRole = config.JellyfinUserRole,
            seerrUserRole = config.SeerrUserRole,
            keycloakAdminUsersBaseUrl,
            secrets = _secrets.GetAllStatus(),
            linkedUsers = _links.All.Count,
            usersOnKeycloak = users.Count(u => IsOurs(u)),
            totalUsers = users.Count,
            localBreakGlassAdmins = users.Count(u => u.HasPermission(PermissionKind.IsAdministrator) && !u.HasPermission(PermissionKind.IsDisabled) && !IsOurs(u)),
            pinnedIssuer = state.PinnedIssuer,
            lastReconcileUtc = state.LastReconcileUtc,
            lastReconcileError = state.LastReconcileError,
            lastAdminEventsPollUtc = state.LastAdminEventsPollUtc,
            lastAdminEventsError = state.LastAdminEventsError,
            lastWebhookUtc = state.LastWebhookUtc,
            pendingActions = state.PendingActions.Count,
            circuitBreaker = state.CircuitBreaker,
            pendingSeerrCleanups = state.PendingSeerrCleanups.Count,
            syncStateError = _state.LoadError,
            alerts = state.Alerts
        });
    }

    /// <summary>Secret status (never values).</summary>
    /// <returns>Status per secret.</returns>
    [HttpGet("Secrets")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public ActionResult GetSecrets()
    {
        NoStore();
        return Ok(_secrets.GetAllStatus());
    }

    /// <summary>Stores a secret in <c>secrets.json</c> (0600). Environment variables still win.</summary>
    /// <param name="request">The secret.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The new status.</returns>
    [HttpPost("Secrets")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult> SetSecret([FromBody] SecretUpdateRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        if (!Enum.TryParse<SecretKind>(request.Kind, true, out var kind) || !Enum.IsDefined(kind))
        {
            return BadRequest(new { error = "Unknown secret kind." });
        }

        var value = request.Value?.Trim();
        if (value is { Length: > 4096 } || (value is not null && value.Any(char.IsControl)))
        {
            return BadRequest(new { error = "The value is too long or contains control characters." });
        }

        await _secrets.SetAsync(kind, value, cancellationToken).ConfigureAwait(false);
        InvalidateCaches();
        _audit.Write("secret.updated", $"Secret {kind} {(string.IsNullOrEmpty(value) ? "cleared" : "updated")} by an administrator.", "info");
        return Ok(_secrets.GetStatus(kind));
    }

    /// <summary>Clears a secret from <c>secrets.json</c>.</summary>
    /// <param name="kind">The kind.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The new status.</returns>
    [HttpDelete("Secrets/{kind}")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public Task<ActionResult> ClearSecret([FromRoute] string kind, CancellationToken cancellationToken)
        => SetSecret(new SecretUpdateRequest { Kind = kind, Value = null }, cancellationToken);

    /// <summary>Re-runs OIDC discovery and reports the bridge mode.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The discovered endpoints.</returns>
    [HttpPost("Discover")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult> Discover(CancellationToken cancellationToken)
    {
        NoStore();
        InvalidateCaches();
        try
        {
            var endpoints = await _discovery.GetAsync(true, cancellationToken).ConfigureAwait(false);
            BridgeModeReport? mode = null;
            string? modeError = null;
            if (_secrets.Get(SecretKind.BridgeClientSecret) is not null)
            {
                try
                {
                    mode = await _router.DescribeModeAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    modeError = ex.Message;
                }
            }

            return Ok(new { ok = true, endpoints, mode, modeError });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Ok(new { ok = false, error = ex.Message });
        }
    }

    /// <summary>Downloads the Keycloak Partial Import JSON.</summary>
    /// <param name="keycloakVersion">Keycloak major version.</param>
    /// <param name="includeViewRealm">Grant the optional view-realm role.</param>
    /// <returns>The file.</returns>
    [HttpGet("Export/PartialImport")]
    [Produces(MediaTypeNames.Application.Json)]
    public ActionResult ExportPartialImport([FromQuery] int keycloakVersion = 26, [FromQuery] bool includeViewRealm = false)
    {
        var json = KeycloakExportGenerator.GeneratePartialImport(Plugin.Config, keycloakVersion, includeViewRealm);
        return File(Encoding.UTF8.GetBytes(json), MediaTypeNames.Application.Json, "keycloak-sync-partial-import.json");
    }

    /// <summary>Downloads the equivalent kcadm.sh script.</summary>
    /// <param name="includeViewRealm">Grant the optional view-realm role.</param>
    /// <returns>The file.</returns>
    [HttpGet("Export/Kcadm")]
    [Produces(MediaTypeNames.Text.Plain)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public ActionResult ExportKcadm([FromQuery] bool includeViewRealm = false)
    {
        string script;
        try
        {
            script = KeycloakExportGenerator.GenerateKcadmScript(Plugin.Config, includeViewRealm);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { error = ex.Message });
        }

        return File(Encoding.UTF8.GetBytes(script), "text/x-shellscript", "keycloak-sync-setup.sh");
    }

    /// <summary>Runs the health check.</summary>
    /// <param name="request">Optional probe credentials.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The check items.</returns>
    [HttpPost("Health/Run")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<List<HealthCheckItem>>> RunHealth([FromBody] HealthCheckRequest? request, CancellationToken cancellationToken)
    {
        NoStore();
        return Ok(await _health.RunAllAsync(request ?? new HealthCheckRequest(), cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Runs the zero-mutation dry run.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The truth table.</returns>
    [HttpPost("DryRun")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<DryRunResult>> DryRun([FromBody] DryRunRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        try
        {
            return Ok(await _dryRun.SimulateAsync(request, cancellationToken).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Ok(new DryRunResult { Errors = { ex.Message } });
        }
    }

    /// <summary>Runs the disposable end-to-end smoke test.</summary>
    /// <param name="request">Must carry <see cref="SmokePhrase"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("SmokeTest")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<SmokeTestResult>> SmokeTest([FromBody] ConfirmRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        if (!Confirmed(request, SmokePhrase))
        {
            return BadRequest(new { error = $"Type \"{SmokePhrase}\" to confirm." });
        }

        return Ok(await _smoke.RunAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <summary>The user matrix.</summary>
    /// <returns>One row per Jellyfin user.</returns>
    [HttpGet("Users")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public ActionResult<List<UserMatrixRow>> GetUsers()
    {
        NoStore();
        var rows = _userManager.GetUsers()
            .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
            .Select(BuildRow)
            .ToList();
        return Ok(rows);
    }

    /// <summary>Finds unlinked Jellyfin users whose username matches an existing unlinked Keycloak account (read-only).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Suggested matches with their Keycloak readiness.</returns>
    [HttpGet("Matches")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult> GetSuggestedMatches(CancellationToken cancellationToken)
    {
        NoStore();
        var config = Plugin.Config;
        if (string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) || string.IsNullOrWhiteSpace(config.Realm))
        {
            return Ok(new { matches = Array.Empty<SuggestedMatchRow>(), checkedUsers = 0, localBreakGlassAdmins = 0 });
        }

        try
        {
            var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
            var allUsers = _userManager.GetUsers().OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase).ToList();
            var localAdmins = allUsers.Count(u => u.HasPermission(PermissionKind.IsAdministrator) && !u.HasPermission(PermissionKind.IsDisabled) && !IsOurs(u));
            var (matches, checkedUsers) = await FindSuggestedMatchesAsync(
                allUsers,
                _links,
                reader,
                (sub, ct) => _guard.EvaluateObservedAsync(sub, reader, ct),
                id => _mutations.AnotherEnabledLocalAdminRemains(id),
                _paths.PluginConfigurationsPath,
                config,
                cancellationToken).ConfigureAwait(false);

            return Ok(new { matches, checkedUsers, localBreakGlassAdmins = localAdmins });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Ok(new { matches = Array.Empty<SuggestedMatchRow>(), checkedUsers = 0, localBreakGlassAdmins = 0, error = ex.Message });
        }
    }

    /// <summary>Searches Keycloak users (for linking).</summary>
    /// <param name="search">Search text.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Matches with their link state.</returns>
    [HttpGet("Keycloak/Users")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult> SearchKeycloakUsers([FromQuery] string? search, CancellationToken cancellationToken)
    {
        NoStore();
        try
        {
            var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
            var users = await reader.SearchUsersAsync(search?.Trim() ?? string.Empty, false, 25, cancellationToken).ConfigureAwait(false);
            return Ok(users.Select(u => new
            {
                id = u.Id,
                username = u.Username,
                email = u.Email,
                enabled = u.Enabled,
                serviceAccount = u.ServiceAccountClientId is not null,
                federated = u.FederationLink is not null,
                linkedTo = _links.GetBySub(u.Id)?.JellyfinUserId
            }));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Ok(new { error = ex.Message });
        }
    }

    /// <summary>Links a Jellyfin user to a Keycloak account and switches it to Keycloak sign-in.</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/Link")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> Link([FromRoute] Guid id, [FromBody] LinkRequest request, CancellationToken cancellationToken)
    {
        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        var kcUser = await ResolveKeycloakUserAsync(reader, request.KeycloakSub, request.Keycloak, cancellationToken).ConfigureAwait(false);
        if (kcUser is null)
        {
            return Ok(MutationResult.Refused("Keycloak user not found (or the search was ambiguous)."));
        }

        var result = await _mutations.LinkAsync(id, kcUser, false, null, cancellationToken).ConfigureAwait(false);
        if (result.Success)
        {
            if (request.GrantJellyfinRole && !string.IsNullOrWhiteSpace(Plugin.Config.JellyfinUserRole))
            {
                try
                {
                    var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
                    if (mutator.Available && mutator.HasCapability("media-roles"))
                    {
                        var grant = await _provisioning.UpdateMediaRolesAsync(id, new[] { Plugin.Config.JellyfinUserRole }, Array.Empty<string>(), cancellationToken).ConfigureAwait(false);
                        if (!grant.Success)
                        {
                            result.Message += $" (Note: could not grant '{Plugin.Config.JellyfinUserRole}' automatically: {grant.Message})";
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    result.Message += $" (Note: could not grant '{Plugin.Config.JellyfinUserRole}' automatically: {ex.Message})";
                }
            }

            await _inbound.SyncUsersAsync(new[] { kcUser.Id }, "link", cancellationToken).ConfigureAwait(false);
        }

        return Ok(result);
    }

    /// <summary>Grants or revokes allowlisted media roles directly in Keycloak for a linked user (Guard SPI).</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">Media roles to grant and/or revoke.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/MediaRoles")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> UpdateMediaRoles([FromRoute] Guid id, [FromBody] MediaRolesRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        var result = await _provisioning.UpdateMediaRolesAsync(id, request.Grant, request.Revoke, cancellationToken).ConfigureAwait(false);
        if (result.Success && _links.GetByJellyfinUserId(id) is { } link)
        {
            await _inbound.SyncUsersAsync(new[] { link.KeycloakSub }, "media-roles", cancellationToken).ConfigureAwait(false);
        }

        return Ok(result);
    }

    /// <summary>Removes a link (the user goes back to local sign-in).</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">Options (optional body).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/Unlink")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> Unlink([FromRoute] Guid id, [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] UnlinkRequest? request, CancellationToken cancellationToken)
        => Ok(await _mutations.UnlinkAsync(id, request?.RestorePreviousPassword == true, cancellationToken).ConfigureAwait(false));

    /// <summary>Switches a linked user between Keycloak and local sign-in.</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">The target.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/Provider")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> SwitchProvider([FromRoute] Guid id, [FromBody] ProviderSwitchRequest request, CancellationToken cancellationToken)
        => Ok(await _mutations.SwitchProviderAsync(id, request.ToKeycloak, request.RestorePreviousPassword, cancellationToken).ConfigureAwait(false));

    /// <summary>Syncs one linked user now.</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The cycle result.</returns>
    [HttpPost("Users/{id}/Sync")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<SyncCycleResult>> SyncUser([FromRoute] Guid id, CancellationToken cancellationToken)
    {
        var link = _links.GetByJellyfinUserId(id);
        if (link is null)
        {
            return NotFound(new { error = "The user is not linked." });
        }

        return Ok(await _inbound.SyncUsersAsync(new[] { link.KeycloakSub }, "manual", cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Updates per-user switches.</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">The flags.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The updated link.</returns>
    [HttpPost("Users/{id}/Flags")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult> SetFlags([FromRoute] Guid id, [FromBody] LinkFlagsRequest request, CancellationToken cancellationToken)
    {
        var user = _userManager.GetUserById(id);
        if (user is null)
        {
            return NotFound(new { error = "Jellyfin user not found." });
        }

        var link = _links.GetByJellyfinUserId(id);
        if (link is null)
        {
            return NotFound(new { error = "The user is not linked." });
        }

        var isAdmin = user.HasPermission(PermissionKind.IsAdministrator);
        if (request.AllowKeycloakDelete == true && !link.AllowKeycloakDelete
            && !string.Equals(request.Confirm?.Trim(), KeycloakDeletePhrase, StringComparison.Ordinal))
        {
            // A permanent, cross-system deletion is only ever armed by an explicit typed confirmation.
            return BadRequest(new { error = $"Type \"{KeycloakDeletePhrase}\" to confirm that deleting this Jellyfin user also deletes their Keycloak account." });
        }

        var enablingOutbound = request.AllowPasswordSyncToKeycloak == true || request.AllowKeycloakDelete == true;
        if (enablingOutbound)
        {
            // Protected users (administrators, or Keycloak accounts that are not provably media-only) can
            // never get an outbound switch: the server re-evaluates now instead of trusting the matrix.
            if (isAdmin)
            {
                return BadRequest(new { error = "Outbound switches cannot be enabled for Jellyfin administrators." });
            }

            GuardEvaluation evaluation;
            try
            {
                evaluation = await _guard.EvaluateAsync(link.KeycloakSub, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return BadRequest(new { error = "The media-only audit could not run, so the switch stays off: " + ex.Message });
            }

            if (!evaluation.Eligible)
            {
                var why = evaluation.Blockers.Count > 0 ? string.Join("; ", evaluation.Blockers) : "not provably media-only";
                _audit.Write("user.flags_refused", "Outbound switch refused for a protected account: " + why, "warning", id, user.Username, link.KeycloakSub);
                return BadRequest(new { error = "This Keycloak account is protected: " + why });
            }
        }

        if (request.SyncStatusFromKeycloak == true && isAdmin && !_mutations.AnotherEnabledLocalAdminRemains(id))
        {
            return BadRequest(new { error = "At least one other enabled local administrator must remain as a backup before enabling automatic status sync on this administrator." });
        }

        var expectedSub = link.KeycloakSub;
        var updated = await _links.ReviseAsync(
            id,
            l =>
            {
                if (!string.Equals(l.KeycloakSub, expectedSub, StringComparison.Ordinal))
                {
                    return;
                }

                if (request.AllowPasswordSyncToKeycloak is { } pw)
                {
                    l.AllowPasswordSyncToKeycloak = pw;
                }

                if (request.AllowKeycloakDelete is { } del)
                {
                    l.AllowKeycloakDelete = del;
                }

                if (request.SyncStatusFromKeycloak is { } syncStatus)
                {
                    l.SyncStatusFromKeycloak = syncStatus;
                }
            },
            cancellationToken).ConfigureAwait(false);
        if (!updated)
        {
            return NotFound(new { error = "The user is not linked." });
        }

        _audit.Write(request.AllowKeycloakDelete == true && !link.AllowKeycloakDelete ? "user.flags_kc_delete_armed" : "user.flags", $"Switches updated: status sync={request.SyncStatusFromKeycloak?.ToString() ?? "unchanged"}, password sync={request.AllowPasswordSyncToKeycloak?.ToString() ?? "unchanged"}, Keycloak delete={request.AllowKeycloakDelete?.ToString() ?? "unchanged"}.", "info", id, user.Username);
        return Ok(_links.GetByJellyfinUserId(id));
    }

    /// <summary>Creates a media user in Keycloak and Jellyfin (needs an outbound backend).</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/CreateMedia")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<ProvisionResult>> CreateMediaUser([FromBody] CreateMediaUserRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        return Ok(await _provisioning.CreateMediaUserAsync(request, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Creates a new media-only Keycloak user for an existing unlinked Jellyfin user and links them (keeps watch history and devices).</summary>
    /// <param name="id">The existing Jellyfin user id.</param>
    /// <param name="request">The Keycloak account details.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/CreateKeycloak")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<ProvisionResult>> CreateKeycloakForExistingUser([FromRoute] Guid id, [FromBody] CreateMediaUserRequest request, CancellationToken cancellationToken)
    {
        NoStore();
        var result = await _provisioning.CreateKeycloakAccountForExistingUserAsync(id, request, cancellationToken).ConfigureAwait(false);
        if (result.Success && !string.IsNullOrEmpty(result.KeycloakSub))
        {
            await _inbound.SyncUsersAsync(new[] { result.KeycloakSub }, "provision-existing", cancellationToken).ConfigureAwait(false);
        }

        return Ok(result);
    }

    /// <summary>Emergency: every Keycloak user back to local sign-in with a random password.</summary>
    /// <param name="request">Must carry <see cref="RevertPhrase"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("RevertAll")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<RevertAllResult>> RevertAll([FromBody] ConfirmRequest request, CancellationToken cancellationToken)
    {
        if (!Confirmed(request, RevertPhrase))
        {
            return BadRequest(new { error = $"Type \"{RevertPhrase}\" to confirm." });
        }

        return Ok(await _mutations.RevertAllToLocalAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Actions planned in shadow mode or halted by the circuit breaker.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The actions.</returns>
    [HttpGet("PendingActions")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult> GetPendingActions(CancellationToken cancellationToken)
    {
        NoStore();
        var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
        return Ok(new
        {
            shadowMode = Plugin.Config.ShadowMode,
            pending = state.PendingActions,
            circuitBreaker = state.CircuitBreaker,
            planHash = state.CircuitBreaker.HaltedPlanHash,
            pendingSeerrCleanups = state.PendingSeerrCleanups,
            syncStateError = _state.LoadError
        });
    }

    /// <summary>Leaves shadow mode ("Approve &amp; Switch to Enforce") and runs a full reconcile.</summary>
    /// <param name="request">Must carry <see cref="EnforcePhrase"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The first enforced cycle.</returns>
    [HttpPost("Enforce")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<SyncCycleResult>> Enforce([FromBody] ConfirmRequest request, CancellationToken cancellationToken)
    {
        if (!Confirmed(request, EnforcePhrase))
        {
            return BadRequest(new { error = $"Type \"{EnforcePhrase}\" to confirm." });
        }

        Plugin.Instance?.MutateConfiguration(c => c.ShadowMode = false);
        _audit.Write("mode.enforce", "Shadow mode turned off by an administrator.", "warning");
        return Ok(await _inbound.ReconcileAllAsync("enforce", cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Returns to shadow mode (log only).</summary>
    /// <returns>No content.</returns>
    [HttpPost("ShadowMode")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public ActionResult EnterShadowMode()
    {
        Plugin.Instance?.MutateConfiguration(c => c.ShadowMode = true);
        _audit.Write("mode.shadow", "Shadow mode turned on by an administrator.", "info");
        return NoContent();
    }

    /// <summary>
    /// Approves the halted batch once. The request must quote the halted plan's hash; every halted
    /// action is re-observed and re-planned, and only those still planned at the same link revision run.
    /// </summary>
    /// <param name="request">Must carry <see cref="ApprovePhrase"/> and the plan hash.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The cycle result.</returns>
    [HttpPost("CircuitBreaker/Approve")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<SyncCycleResult>> ApproveCircuitBreaker([FromBody] ConfirmRequest request, CancellationToken cancellationToken)
    {
        if (!Confirmed(request, ApprovePhrase))
        {
            return BadRequest(new { error = $"Type \"{ApprovePhrase}\" to confirm." });
        }

        if (string.IsNullOrWhiteSpace(request.PlanHash))
        {
            return BadRequest(new { error = "Quote the halted plan hash shown on the dashboard." });
        }

        return Ok(await _inbound.ApproveCircuitBreakerAsync(request.PlanHash.Trim(), cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Runs a full reconcile now.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The cycle result.</returns>
    [HttpPost("Reconcile")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<SyncCycleResult>> Reconcile(CancellationToken cancellationToken)
        => Ok(await _inbound.ReconcileAllAsync("manual", cancellationToken).ConfigureAwait(false));

    /// <summary>Recent audit entries, newest first.</summary>
    /// <param name="limit">Maximum entries (1-1000).</param>
    /// <param name="filter">Case-insensitive text filter.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The entries.</returns>
    [HttpGet("Audit")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<AuditEntry>>> GetAudit([FromQuery] int limit = 200, [FromQuery] string? filter = null, CancellationToken cancellationToken = default)
    {
        NoStore();
        return Ok(await _audit.ReadRecentAsync(Math.Clamp(limit, 1, 1000), filter, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Dismisses a dashboard alert.</summary>
    /// <param name="alertId">The alert id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>No content.</returns>
    [HttpPost("Alerts/{alertId}/Dismiss")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<ActionResult> DismissAlert([FromRoute] string alertId, CancellationToken cancellationToken)
    {
        await _state.UpdateAsync(s => s.Alerts.RemoveAll(a => string.Equals(a.Id, alertId, StringComparison.Ordinal)), cancellationToken).ConfigureAwait(false);
        return NoContent();
    }

    /// <summary>
    /// Clears the pinned issuer so the next cycle pins the current one (after a deliberate realm move),
    /// together with every 404 observation, deletion deadline and the circuit breaker. Also resets a
    /// corrupt sync-state file (kept aside).
    /// </summary>
    /// <param name="request">Must carry <see cref="ApprovePhrase"/>.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What was reset.</returns>
    [HttpPost("Issuer/Repin")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult> RepinIssuer([FromBody] ConfirmRequest request, CancellationToken cancellationToken)
    {
        if (!Confirmed(request, ApprovePhrase))
        {
            return BadRequest(new { error = $"Type \"{ApprovePhrase}\" to confirm." });
        }

        var message = await _inbound.RepinIssuerAsync(cancellationToken).ConfigureAwait(false);
        InvalidateCaches();
        return Ok(new { message });
    }

    private static bool Confirmed(ConfirmRequest? request, string phrase)
        => string.Equals(request?.Confirm?.Trim(), phrase, StringComparison.Ordinal);

    private static bool IsOurs(User user)
        => string.Equals(user.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal);

    private UserMatrixRow BuildRow(User user)
    {
        var link = _links.GetByJellyfinUserId(user.Id);
        var providerId = user.AuthenticationProviderId;
        string provider = IsOurs(user)
            ? "Keycloak"
            : string.Equals(providerId, UserMutationService.DefaultAuthenticationProviderId, StringComparison.Ordinal) ? "Local" : "Other";

        string status;
        if (UserMutationService.IsLockedByJellyfin(user, link))
        {
            status = "Locked by Jellyfin";
        }
        else if (user.HasPermission(PermissionKind.IsDisabled))
        {
            status = link?.DisabledByPlugin == true ? "Disabled by Plugin" : "Disabled";
        }
        else
        {
            status = "Active";
        }

        string eligibility = link is null ? "Not linked" : link.MediaOnly switch
        {
            true => "Media-only",
            false => "Protected",
            null => "Unknown"
        };

        var isAdmin = user.HasPermission(PermissionKind.IsAdministrator);
        var canLink = !isAdmin || _mutations.AnotherEnabledLocalAdminRemains(user.Id);
        var cannotLinkReason = canLink ? null : "At least one enabled administrator must stay on local sign-in (break-glass). Create or enable another local administrator first.";

        return new UserMatrixRow
        {
            JellyfinUserId = user.Id,
            Username = user.Username,
            IsAdministrator = isAdmin,
            Provider = provider,
            ProviderId = providerId,
            Status = status,
            Link = link,
            Eligibility = eligibility,
            CanLinkToKeycloak = canLink,
            CannotLinkReason = cannotLinkReason,
            HasMigratablePassword = link is null && !IsOurs(user) && JellyfinPasswordHashParser.CanMigrate(user.Password),
            SyncStatusEnabled = link?.ShouldSyncStatus(isAdmin) ?? !isAdmin,
            CanRestoreLocalPassword = UserMutationService.HasRestorableLocalPassword(user, link)
        };
    }

    /// <summary>
    /// Scans unlinked Jellyfin users (excluding ShareLinks/prefix-excluded guests; keeping normal users
    /// with "Hide this user from login screens" enabled) for exact case-insensitive username matches in
    /// Keycloak. Read-only; never links anything automatically.
    /// </summary>
    /// <param name="allUsers">All Jellyfin users.</param>
    /// <param name="links">Existing links.</param>
    /// <param name="reader">Keycloak reader.</param>
    /// <param name="evaluateObserved">Role/eligibility observer for non-Guard readers.</param>
    /// <param name="anotherLocalAdminRemains">Checks whether another enabled local admin remains for a given admin user id.</param>
    /// <param name="pluginConfigurationsPath">Jellyfin plugin configuration folder (for ShareLinks prefix).</param>
    /// <param name="config">Plugin configuration.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The suggested matches and number of unlinked users inspected.</returns>
    internal static async Task<(List<SuggestedMatchRow> Matches, int CheckedUsers)> FindSuggestedMatchesAsync(
        IReadOnlyList<User> allUsers,
        LinkStore links,
        IKeycloakAdminClient reader,
        Func<string, CancellationToken, Task<ObservedSubject>> evaluateObserved,
        Func<Guid, bool> anotherLocalAdminRemains,
        string pluginConfigurationsPath,
        Configuration.PluginConfiguration config,
        CancellationToken cancellationToken)
    {
        var matches = new List<SuggestedMatchRow>();
        var checkedUsers = 0;
        var excludedPrefixes = new[] { JellyfinUserEventConsumer.ReadShareLinksPrefix(pluginConfigurationsPath) }
            .Concat(config.ExcludedUsernamePrefixes ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .ToList();

        foreach (var jfUser in allUsers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (checkedUsers >= 200)
            {
                break;
            }

            if (links.GetByJellyfinUserId(jfUser.Id) is not null)
            {
                continue;
            }

            if (excludedPrefixes.Any(p => jfUser.Username.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            checkedUsers++;

            KeycloakUser? kcUser = null;
            bool? hasJellyfinRole = null;
            bool? hasSeerrRole = null;
            string eligibility = "Unknown";
            bool rolesChecked = false;

            if (reader is GuardSpiKeycloakAdminClient guardClient)
            {
                var verdict = await guardClient.LookupByAsync("username", jfUser.Username, cancellationToken).ConfigureAwait(false);
                if (verdict is not null && string.Equals(verdict.User.Username, jfUser.Username, StringComparison.OrdinalIgnoreCase))
                {
                    kcUser = verdict.User;
                    hasJellyfinRole = verdict.EffectiveRealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
                    hasSeerrRole = verdict.EffectiveRealmRoles.Contains(config.SeerrUserRole, StringComparer.Ordinal);
                    eligibility = verdict.Eligible ? "Media-only" : "Protected";
                    rolesChecked = true;
                }
            }
            else
            {
                var found = await reader.SearchUsersAsync(jfUser.Username, true, 2, cancellationToken).ConfigureAwait(false);
                var exact = found.Where(u => string.Equals(u.Username, jfUser.Username, StringComparison.OrdinalIgnoreCase)).ToList();
                if (exact.Count == 1)
                {
                    kcUser = exact[0];
                    try
                    {
                        var observed = await evaluateObserved(kcUser.Id, cancellationToken).ConfigureAwait(false);
                        if (observed.Evaluation.RolesKnown)
                        {
                            hasJellyfinRole = observed.Evaluation.HasJellyfinRole;
                            hasSeerrRole = observed.Evaluation.HasSeerrRole;
                            rolesChecked = true;
                        }

                        if (!observed.Evaluation.Indeterminate)
                        {
                            eligibility = observed.Evaluation.Eligible ? "Media-only" : "Protected";
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        // Leave role readiness unknown so the UI notes it clearly.
                        _ = ex;
                    }
                }
            }

            if (kcUser is null
                || !string.IsNullOrEmpty(kcUser.ServiceAccountClientId)
                || links.GetBySub(kcUser.Id) is not null)
            {
                continue;
            }

            var isAdmin = jfUser.HasPermission(PermissionKind.IsAdministrator);
            var canLink = !isAdmin || anotherLocalAdminRemains(jfUser.Id);
            var pendingActions = kcUser.RequiredActions?.Where(a => !string.IsNullOrWhiteSpace(a)).ToList() ?? new List<string>();
            var warnings = new List<string>();
            if (!kcUser.Enabled)
            {
                warnings.Add("Account is disabled in Keycloak.");
            }

            if (rolesChecked && hasJellyfinRole == false)
            {
                warnings.Add($"Missing the '{config.JellyfinUserRole}' role in Keycloak.");
            }
            else if (!rolesChecked)
            {
                warnings.Add("Keycloak roles could not be checked; verify the '" + config.JellyfinUserRole + "' role before linking.");
            }

            if (pendingActions.Count > 0)
            {
                warnings.Add("Pending Keycloak required actions: " + string.Join(", ", pendingActions) + " (user must finish them in a browser first).");
            }

            matches.Add(new SuggestedMatchRow
            {
                JellyfinUserId = jfUser.Id,
                JellyfinUsername = jfUser.Username,
                IsAdministrator = isAdmin,
                CanLink = canLink,
                CannotLinkReason = canLink ? null : "At least one enabled administrator must stay on local sign-in (break-glass).",
                KeycloakSub = kcUser.Id,
                KeycloakUsername = kcUser.Username,
                KeycloakEmail = kcUser.Email,
                KeycloakEnabled = kcUser.Enabled,
                HasJellyfinRole = hasJellyfinRole,
                HasSeerrRole = hasSeerrRole,
                PendingRequiredActions = pendingActions,
                Eligibility = isAdmin ? "Protected" : eligibility,
                ReadyToSignIn = kcUser.Enabled && hasJellyfinRole == true && pendingActions.Count == 0,
                Warnings = warnings
            });
        }

        return (matches, checkedUsers);
    }

    /// <summary>
    /// Resolves the Keycloak user to link. An explicit <paramref name="keycloakSub"/> (from the picker) is
    /// resolved ONLY by an exact <c>sub</c> lookup. A typed identifier is first tried as an exact
    /// <c>sub</c> (Keycloak ids may be opaque, non-GUID strings) and only when no such user exists is it
    /// searched as an exact username/email.
    /// </summary>
    /// <param name="reader">The reader.</param>
    /// <param name="keycloakSub">The picked id, if any.</param>
    /// <param name="identifier">The typed id, username or email.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The user, or null when not found or ambiguous.</returns>
    internal static async Task<KeycloakUser?> ResolveKeycloakUserAsync(IKeycloakAdminClient reader, string? keycloakSub, string? identifier, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reader);
        var sub = keycloakSub?.Trim();
        if (!string.IsNullOrEmpty(sub))
        {
            // A picked id never falls back to a search: a wrong or vanished id must not link someone else.
            return await ExactBySubAsync(reader, sub, cancellationToken).ConfigureAwait(false);
        }

        var query = identifier?.Trim();
        if (string.IsNullOrEmpty(query))
        {
            return null;
        }

        var lookup = await reader.LookupUserAsync(query, cancellationToken).ConfigureAwait(false);
        if (lookup.Status == KeycloakLookupStatus.Found)
        {
            return lookup.User is not null && string.Equals(lookup.User.Id, query, StringComparison.Ordinal) ? lookup.User : null;
        }

        if (lookup.Status != KeycloakLookupStatus.UserNotFound || Guid.TryParse(query, out _))
        {
            // Indeterminate, protected, or a GUID that is not a user: never guess by searching.
            return null;
        }

        var found = await reader.SearchUsersAsync(query, true, 5, cancellationToken).ConfigureAwait(false);
        var exact = found.Where(u => string.Equals(u.Username, query, StringComparison.OrdinalIgnoreCase)
            || string.Equals(u.Email, query, StringComparison.OrdinalIgnoreCase)).ToList();
        return exact.Count == 1 ? exact[0] : null;
    }

    private static async Task<KeycloakUser?> ExactBySubAsync(IKeycloakAdminClient reader, string sub, CancellationToken cancellationToken)
    {
        var lookup = await reader.LookupUserAsync(sub, cancellationToken).ConfigureAwait(false);
        return lookup.Status == KeycloakLookupStatus.Found && lookup.User is not null && string.Equals(lookup.User.Id, sub, StringComparison.Ordinal) ? lookup.User : null;
    }

    private void InvalidateCaches()
    {
        _discovery.Invalidate();
        _tokens.Invalidate();
        _validator.Invalidate();
        _router.Invalidate();
        _guard.InvalidateBaseline();
        _standard.InvalidateClientCache();
    }

    private void NoStore() => Response.Headers.CacheControl = "no-store";
}
