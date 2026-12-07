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
}

/// <summary>Provider switch request.</summary>
public sealed class ProviderSwitchRequest
{
    /// <summary>Gets or sets a value indicating whether the target is Keycloak (false = local).</summary>
    public bool ToKeycloak { get; set; }
}

/// <summary>Per-user flag update.</summary>
public sealed class LinkFlagsRequest
{
    /// <summary>Gets or sets the password sync switch.</summary>
    public bool? AllowPasswordSyncToKeycloak { get; set; }

    /// <summary>Gets or sets the Keycloak delete switch.</summary>
    public bool? AllowKeycloakDelete { get; set; }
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
}

/// <summary>
/// Administrator API for the dashboard. Every endpoint requires an elevated (administrator)
/// session; secrets are write-only (only their status is ever returned).
/// </summary>
[ApiController]
[Route("KeycloakSync")]
[Authorize(Policy = Policies.RequiresElevation)]
[Produces(MediaTypeNames.Application.Json)]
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
        SmokeTestService smoke)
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
        return Ok(new
        {
            version = Plugin.PluginVersion,
            configured = !string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) && !string.IsNullOrWhiteSpace(config.Realm),
            shadowMode = config.ShadowMode,
            outboundMode = config.OutboundMode.ToString(),
            secrets = _secrets.GetAllStatus(),
            linkedUsers = _links.All.Count,
            usersOnKeycloak = users.Count(u => IsOurs(u)),
            totalUsers = users.Count,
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
            await _inbound.SyncUsersAsync(new[] { kcUser.Id }, "link", cancellationToken).ConfigureAwait(false);
        }

        return Ok(result);
    }

    /// <summary>Removes a link (the user goes back to local sign-in).</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/Unlink")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> Unlink([FromRoute] Guid id, CancellationToken cancellationToken)
        => Ok(await _mutations.UnlinkAsync(id, cancellationToken).ConfigureAwait(false));

    /// <summary>Switches a linked user between Keycloak and local sign-in.</summary>
    /// <param name="id">Jellyfin user id.</param>
    /// <param name="request">The target.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    [HttpPost("Users/{id}/Provider")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<ActionResult<MutationResult>> SwitchProvider([FromRoute] Guid id, [FromBody] ProviderSwitchRequest request, CancellationToken cancellationToken)
        => Ok(await _mutations.SwitchProviderAsync(id, request.ToKeycloak, cancellationToken).ConfigureAwait(false));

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

        var enabling = request.AllowPasswordSyncToKeycloak == true || request.AllowKeycloakDelete == true;
        if (enabling)
        {
            // Protected users (administrators, or Keycloak accounts that are not provably media-only) can
            // never get an outbound switch: the server re-evaluates now instead of trusting the matrix.
            if (user.HasPermission(PermissionKind.IsAdministrator))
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
            },
            cancellationToken).ConfigureAwait(false);
        if (!updated)
        {
            return NotFound(new { error = "The user is not linked." });
        }

        _audit.Write("user.flags", $"Switches updated: password sync={request.AllowPasswordSyncToKeycloak?.ToString() ?? "unchanged"}, Keycloak delete={request.AllowKeycloakDelete?.ToString() ?? "unchanged"}.", "info", id, user.Username);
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

        return new UserMatrixRow
        {
            JellyfinUserId = user.Id,
            Username = user.Username,
            IsAdministrator = user.HasPermission(PermissionKind.IsAdministrator),
            Provider = provider,
            ProviderId = providerId,
            Status = status,
            Link = link,
            Eligibility = eligibility
        };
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
