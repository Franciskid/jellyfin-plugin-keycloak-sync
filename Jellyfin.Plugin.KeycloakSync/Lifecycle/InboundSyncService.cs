using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>Result of one sync cycle.</summary>
public sealed class SyncCycleResult
{
    /// <summary>Gets or sets what triggered the cycle.</summary>
    public string Trigger { get; set; } = string.Empty;

    /// <summary>Gets or sets when it started.</summary>
    public DateTime StartedUtc { get; set; }

    /// <summary>Gets or sets a value indicating whether Shadow Mode was on.</summary>
    public bool Shadow { get; set; }

    /// <summary>Gets or sets the users examined.</summary>
    public int UsersExamined { get; set; }

    /// <summary>Gets or sets the planned actions.</summary>
    public List<PlannedAction> Planned { get; set; } = new();

    /// <summary>Gets or sets what was applied.</summary>
    public List<string> Applied { get; set; } = new();

    /// <summary>Gets or sets errors.</summary>
    public List<string> Errors { get; set; } = new();

    /// <summary>Gets or sets notes.</summary>
    public List<string> Notes { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether the circuit breaker halted the cycle.</summary>
    public bool BreakerTripped { get; set; }

    /// <summary>Gets or sets a value indicating whether the cycle was skipped entirely.</summary>
    public bool Skipped { get; set; }

    /// <summary>Gets or sets the hash of the planned actions (quoted by APPROVE when the breaker halts them).</summary>
    public string? PlanHash { get; set; }
}

/// <summary>The actor of a Guard SPI webhook.</summary>
public sealed class KeycloakWebhookActor
{
    /// <summary>Gets or sets the client id.</summary>
    [JsonPropertyName("clientId")]
    public string? ClientId { get; set; }

    /// <summary>Gets or sets the user id.</summary>
    [JsonPropertyName("userId")]
    public string? UserId { get; set; }
}

/// <summary>Wire DTO of a Guard SPI webhook body (<c>WebhookEvents.payload</c>).</summary>
public sealed class KeycloakWebhookEvent
{
    /// <summary>The <c>source</c> every SPI webhook carries.</summary>
    public const string ExpectedSource = "keycloak-media-bridge";

    /// <summary>Event types the SPI sends.</summary>
    public static readonly IReadOnlyList<string> KnownEventTypes = new[]
    {
        "USER_CREATED", "USER_UPDATED", "USER_DELETED", "USER_ROLES_CHANGED", "USER_GROUPS_CHANGED", "USER_PASSWORD_CHANGED", "STRUCTURE_CHANGED"
    };

    /// <summary>Kinds the SPI sends.</summary>
    public static readonly IReadOnlyList<string> KnownKinds = new[] { "admin", "user", "bridge" };

    /// <summary>Gets or sets the delivery id.</summary>
    [JsonPropertyName("deliveryId")]
    public string? DeliveryId { get; set; }

    /// <summary>Gets or sets the source (<c>keycloak-media-bridge</c>).</summary>
    [JsonPropertyName("source")]
    public string? Source { get; set; }

    /// <summary>Gets or sets the SPI version.</summary>
    [JsonPropertyName("version")]
    public string? Version { get; set; }

    /// <summary>Gets or sets the kind (<c>admin</c>, <c>user</c>, <c>bridge</c>).</summary>
    [JsonPropertyName("kind")]
    public string? Kind { get; set; }

    /// <summary>Gets or sets the event type.</summary>
    [JsonPropertyName("eventType")]
    public string? EventType { get; set; }

    /// <summary>Gets or sets the affected user id.</summary>
    [JsonPropertyName("userId")]
    public string? UserId { get; set; }

    /// <summary>Gets or sets a value indicating whether a full reconcile is required.</summary>
    [JsonPropertyName("requiresFullReconcile")]
    public bool? RequiresFullReconcile { get; set; }

    /// <summary>Gets or sets the realm id.</summary>
    [JsonPropertyName("realmId")]
    public string? RealmId { get; set; }

    /// <summary>Gets or sets the realm name.</summary>
    [JsonPropertyName("realm")]
    public string? Realm { get; set; }

    /// <summary>Gets or sets the source Keycloak event id.</summary>
    [JsonPropertyName("sourceEventId")]
    public string? SourceEventId { get; set; }

    /// <summary>Gets or sets the source Keycloak event type.</summary>
    [JsonPropertyName("sourceEventType")]
    public string? SourceEventType { get; set; }

    /// <summary>Gets or sets the admin resource path.</summary>
    [JsonPropertyName("resourcePath")]
    public string? ResourcePath { get; set; }

    /// <summary>Gets or sets when it happened (epoch ms).</summary>
    [JsonPropertyName("occurredAt")]
    public long? OccurredAt { get; set; }

    /// <summary>Gets or sets the actor.</summary>
    [JsonPropertyName("actor")]
    public KeycloakWebhookActor? Actor { get; set; }

    /// <summary>Gets a value indicating whether the event asks for a full reconcile.</summary>
    [JsonIgnore]
    public bool NeedsFullReconcile => RequiresFullReconcile == true || string.Equals(EventType, "STRUCTURE_CHANGED", StringComparison.Ordinal) || string.IsNullOrEmpty(UserId);

    /// <summary>Validates the body against the contract. Returns null when valid, else why not.</summary>
    /// <returns>The problem, or null.</returns>
    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(DeliveryId))
        {
            return "deliveryId is missing";
        }

        if (!string.Equals(Source, ExpectedSource, StringComparison.Ordinal))
        {
            return "source is not " + ExpectedSource;
        }

        if (string.IsNullOrEmpty(EventType) || !KnownEventTypes.Contains(EventType, StringComparer.Ordinal))
        {
            return "unknown eventType '" + EventType + "'";
        }

        if (string.IsNullOrEmpty(Kind) || !KnownKinds.Contains(Kind, StringComparer.Ordinal))
        {
            return "unknown kind '" + Kind + "'";
        }

        if (RequiresFullReconcile is null || OccurredAt is null || string.IsNullOrWhiteSpace(Realm))
        {
            return "requiresFullReconcile, occurredAt and realm are required";
        }

        if (string.Equals(EventType, "USER_DELETED", StringComparison.Ordinal) && string.IsNullOrWhiteSpace(UserId))
        {
            return "USER_DELETED without userId";
        }

        return null;
    }
}

/// <summary>
/// The connection a cycle is bound to: the reader is bound to the verified discovery result (so a
/// mid-cycle configuration change cannot swap endpoints under it) and everything is re-checked before
/// any mutation.
/// </summary>
internal sealed record ConnectionSnapshot(string ConfigFingerprint, string Issuer, string AdminRealmBaseUrl, string RealmBaseUrl, IKeycloakAdminClient Reader);

/// <summary>
/// Keycloak to Jellyfin/Seerr sync with every anti-mass-wipe safeguard of plan §4.5: Shadow Mode by
/// default (actions only recorded), realm-issuer pinning (halted, never reset, when the state file is
/// corrupt), 404s counted only when the body says <c>User not found</c> and seen twice at least
/// 5 minutes apart (or a signed <c>USER_DELETED</c> plus a fresh definitive 404), disable-then-delete
/// after a grace period with hard delete off by default, a latching circuit breaker with a rolling
/// window and plan-hash approval, stale-plan refusal through link revisions, and a hard admin lock.
/// Cycles are serialized and each is bound to one connection snapshot.
/// </summary>
public sealed class InboundSyncService
{
    private readonly IUserManager _userManager;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly OidcDiscoveryService _discovery;
    private readonly UserMutationService _mutations;
    private readonly SeerrSyncClient _seerr;
    private readonly LinkStore _links;
    private readonly SyncStateStore _state;
    private readonly SyncSuppressionRegistry _suppression;
    private readonly AuditLogStore _audit;
    private readonly TimeProvider _time;
    private readonly ILogger<InboundSyncService> _logger;
    private readonly SemaphoreSlim _cycleGate = new(1, 1);

    /// <summary>Initializes a new instance of the <see cref="InboundSyncService"/> class.</summary>
    /// <param name="userManager">User manager (reads only; writes go through <see cref="UserMutationService"/>).</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="mutations">User mutations.</param>
    /// <param name="seerr">Seerr client.</param>
    /// <param name="links">Links.</param>
    /// <param name="state">Sync state.</param>
    /// <param name="suppression">Echo suppression.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public InboundSyncService(
        IUserManager userManager,
        KeycloakClientRouter router,
        MutationGuardEvaluator guard,
        OidcDiscoveryService discovery,
        UserMutationService mutations,
        SeerrSyncClient seerr,
        LinkStore links,
        SyncStateStore state,
        SyncSuppressionRegistry suppression,
        AuditLogStore audit,
        TimeProvider time,
        ILogger<InboundSyncService> logger)
    {
        _userManager = userManager;
        _router = router;
        _guard = guard;
        _discovery = discovery;
        _mutations = mutations;
        _seerr = seerr;
        _links = links;
        _state = state;
        _suppression = suppression;
        _audit = audit;
        _time = time;
        _logger = logger;
    }

    /// <summary>Reconciles every linked user.</summary>
    /// <param name="trigger">What triggered it.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The result.</returns>
    public Task<SyncCycleResult> ReconcileAllAsync(string trigger, CancellationToken cancellationToken)
        => RunCycleAsync(trigger, null, null, cancellationToken);

    /// <summary>Syncs specific Keycloak users (Admin Events / webhooks / "Sync Now").</summary>
    /// <param name="subs">Keycloak ids.</param>
    /// <param name="trigger">What triggered it.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The result.</returns>
    public Task<SyncCycleResult> SyncUsersAsync(IReadOnlyCollection<string> subs, string trigger, CancellationToken cancellationToken)
        => RunCycleAsync(trigger, subs, null, cancellationToken);

    /// <summary>Handles a verified, validated Guard SPI webhook.</summary>
    /// <param name="webhook">The event.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The result.</returns>
    public async Task<SyncCycleResult> HandleWebhookAsync(KeycloakWebhookEvent webhook, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(webhook);
        var type = webhook.EventType ?? "UNKNOWN";
        if (_state.LoadError is null)
        {
            await _state.UpdateAsync(s => { s.LastWebhookUtc = _time.GetUtcNow().UtcDateTime; }, cancellationToken).ConfigureAwait(false);
        }

        if (webhook.NeedsFullReconcile)
        {
            _guard.InvalidateBaseline();
            _router.Standard.InvalidateClientCache();
            return await ReconcileAllAsync("webhook:" + type, cancellationToken).ConfigureAwait(false);
        }

        var sub = webhook.UserId!;
        if (_suppression.IsKeycloakUserSuppressed(sub))
        {
            return new SyncCycleResult { Trigger = "webhook:" + type, Skipped = true, Notes = { "Echo of the plugin's own change." } };
        }

        // Only USER_DELETED can confirm a deletion, and the planner still requires a fresh definitive 404.
        var confirmed = string.Equals(type, "USER_DELETED", StringComparison.Ordinal)
            ? new HashSet<string>(StringComparer.Ordinal) { sub }
            : null;
        return await RunCycleAsync("webhook:" + type, new[] { sub }, confirmed, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Approves the halted batch of a tripped circuit breaker. The hash must equal the reviewed plan's
    /// hash exactly; every halted item is then re-observed and revalidated, and only items that are
    /// still planned, unchanged, are applied. The breaker is cleared afterwards.
    /// </summary>
    /// <param name="planHash">The hash shown with the halted plan.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What was applied.</returns>
    public async Task<SyncCycleResult> ApproveCircuitBreakerAsync(string? planHash, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var now = _time.GetUtcNow().UtcDateTime;
        var result = new SyncCycleResult { Trigger = "breaker-approved", StartedUtc = now, Shadow = config.ShadowMode };
        if (_state.LoadError is { } loadError)
        {
            result.Skipped = true;
            result.Errors.Add("sync-state.json is corrupt (" + loadError + "); nothing approved.");
            return result;
        }

        await _cycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
            var breaker = state.CircuitBreaker;
            if (!breaker.Tripped)
            {
                result.Skipped = true;
                result.Notes.Add("The circuit breaker is not tripped.");
                return result;
            }

            if (string.IsNullOrWhiteSpace(planHash) || !string.Equals(planHash.Trim(), breaker.HaltedPlanHash, StringComparison.Ordinal))
            {
                result.Skipped = true;
                result.Errors.Add("The plan hash does not match the halted plan; review the current halted actions and approve that exact plan.");
                return result;
            }

            if (config.ShadowMode || !config.EnableInboundSync)
            {
                result.Skipped = true;
                result.Errors.Add("Shadow Mode is on or inbound sync is off; nothing can be applied.");
                return result;
            }

            var snapshot = await CaptureConnectionAsync(result, cancellationToken).ConfigureAwait(false);
            if (snapshot is null)
            {
                return result;
            }

            _audit.Write("breaker.approved", $"Administrator approved halted plan {breaker.HaltedPlanHash} ({breaker.HaltedActions.Count} actions); each item is revalidated.", "critical");
            var approvedCleanups = breaker.HaltedActions.Where(a => a.PendingCleanup).ToList();
            if (approvedCleanups.Count > 0 && await ConnectionStillValidAsync(snapshot, cancellationToken).ConfigureAwait(false))
            {
                await ApplyPendingSeerrCleanupsAsync(approvedCleanups, result, cancellationToken).ConfigureAwait(false);
            }

            foreach (var group in breaker.HaltedActions.Where(a => !a.PendingCleanup).GroupBy(a => a.JellyfinUserId))
            {
                var link = _links.GetByJellyfinUserId(group.Key);
                var jfUser = _userManager.GetUserById(group.Key);
                if (link is null || jfUser is null)
                {
                    result.Notes.Add($"{group.First().JellyfinUsername}: link or user gone; skipped.");
                    continue;
                }

                // Re-observe now and only apply what the fresh plan still contains.
                var (plan, _, _) = await ObserveAndPlanAsync(link, jfUser, true, null, state, snapshot, config, now, result, cancellationToken).ConfigureAwait(false);
                foreach (var action in group)
                {
                    if (!plan.Actions.Any(a => a.Kind == action.Kind && a.LinkRevision == action.LinkRevision))
                    {
                        result.Notes.Add($"{action.Kind} {action.JellyfinUsername}: no longer planned; skipped.");
                        continue;
                    }

                    if (!await ApplyAsync(action, config, snapshot, result, cancellationToken).ConfigureAwait(false))
                    {
                        break;
                    }
                }
            }

            await _state.UpdateAsync(
                s =>
                {
                    s.CircuitBreaker = new CircuitBreakerState();
                    s.Alerts.RemoveAll(a => a.Message.StartsWith("Circuit breaker", StringComparison.Ordinal));
                },
                cancellationToken).ConfigureAwait(false);
            return result;
        }
        finally
        {
            _cycleGate.Release();
        }
    }

    /// <summary>
    /// Re-pins the realm issuer (after an intended Keycloak move). Clears every 404 observation, deletion
    /// deadline and the breaker, since they were observed against the old identity. When the state file is
    /// corrupt, this is also the administrator's way to reset it (the corrupt file is kept aside).
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A description.</returns>
    public async Task<string> RepinIssuerAsync(CancellationToken cancellationToken)
    {
        await _cycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string message;
            if (_state.LoadError is not null)
            {
                var backup = await _state.ResetCorruptStateAsync(cancellationToken).ConfigureAwait(false);
                message = "Corrupt sync-state.json reset" + (backup is null ? "." : " (kept as " + System.IO.Path.GetFileName(backup) + ").");
            }
            else
            {
                await _state.UpdateAsync(
                    s =>
                    {
                        s.PinnedIssuer = null;
                        s.PinnedRealmId = null;
                        s.NotFound.Clear();
                        s.PendingActions.Clear();
                        s.CircuitBreaker = new CircuitBreakerState();
                        s.Alerts.RemoveAll(a => a.Message.StartsWith("Realm identity changed", StringComparison.Ordinal) || a.Message.StartsWith("Circuit breaker", StringComparison.Ordinal));
                    },
                    cancellationToken).ConfigureAwait(false);
                message = "Issuer and realm-id pins cleared.";
            }

            foreach (var link in _links.All.Where(l => l.KeycloakDeletedConfirmedUtc is not null || l.PendingDeleteAfterUtc is not null).ToList())
            {
                await _links.UpdateAsync(link.JellyfinUserId, l => { l.KeycloakDeletedConfirmedUtc = null; l.PendingDeleteAfterUtc = null; }, cancellationToken).ConfigureAwait(false);
            }

            message += " 404 observations, deletion deadlines and the circuit breaker were cleared; the next cycle pins the current issuer.";
            _audit.Write("sync.issuer_repinned", message, "critical");
            return message;
        }
        finally
        {
            _cycleGate.Release();
        }
    }

    private static string ConfigFingerprint(PluginConfiguration config)
        => string.Join('|', config.KeycloakPublicUrl, config.KeycloakInternalUrl, config.Realm, config.KeycloakPublicIssuer, config.BridgeClientId, config.ManagedGroupName, config.JellyfinUserRole, config.SeerrUserRole);

    private async Task<SyncCycleResult> RunCycleAsync(string trigger, IReadOnlyCollection<string>? subs, ISet<string>? webhookConfirmedDeletes, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var now = _time.GetUtcNow().UtcDateTime;
        var result = new SyncCycleResult { Trigger = trigger, StartedUtc = now, Shadow = config.ShadowMode };
        if (!config.EnableInboundSync)
        {
            result.Skipped = true;
            result.Notes.Add("Inbound sync is off.");
            return result;
        }

        if (_state.LoadError is { } loadError)
        {
            result.Skipped = true;
            result.Errors.Add("sync-state.json is corrupt (" + loadError + "); inbound sync is halted. Reset it from the dashboard (Re-pin issuer).");
            return result;
        }

        var full = subs is null;
        await _cycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            try
            {
                var snapshot = await CaptureConnectionAsync(result, cancellationToken).ConfigureAwait(false);
                if (snapshot is null)
                {
                    return result;
                }

                var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
                if (!config.ShadowMode && state.CircuitBreaker.Tripped)
                {
                    // Latched: neither full nor targeted cycles run until an administrator clears it.
                    result.Skipped = true;
                    result.BreakerTripped = true;
                    result.Notes.Add("Circuit breaker is tripped (" + state.CircuitBreaker.Reason + "); sync is paused until the halted plan is approved or the breaker is cleared.");
                    return result;
                }

                // Pending Seerr cleanups are planned like any other destructive action: previewed in Shadow
                // Mode, counted by the circuit breaker, and only executed once both allow it.
                var cleanupActions = full ? await PlanPendingSeerrCleanupsAsync(now, cancellationToken).ConfigureAwait(false) : new List<PlannedAction>();

                var targets = full
                    ? _links.All.ToList()
                    : subs!.Distinct(StringComparer.Ordinal).Select(s => _links.GetBySub(s)).Where(l => l is not null).Select(l => l!).ToList();

                var plans = new List<(LinkRecord Link, UserSyncPlan Plan, GuardEvaluation? Eval, KeycloakUser? User)>();
                foreach (var link in targets)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var jfUser = _userManager.GetUserById(link.JellyfinUserId);
                    if (jfUser is null)
                    {
                        if (full)
                        {
                            await _links.RemoveAsync(link.JellyfinUserId, cancellationToken).ConfigureAwait(false);
                            _audit.Write("link.orphan_removed", "Removed a link whose Jellyfin user no longer exists.", "info", link.JellyfinUserId, link.KeycloakUsername, link.KeycloakSub);
                        }

                        continue;
                    }

                    result.UsersExamined++;
                    var (plan, eval, user) = await ObserveAndPlanAsync(link, jfUser, true, webhookConfirmedDeletes, state, snapshot, config, now, result, cancellationToken).ConfigureAwait(false);
                    plans.Add((link, plan, eval, user));
                }

                var actions = plans.SelectMany(p => p.Plan.Actions).Concat(cleanupActions).ToList();
                result.Planned = actions;
                result.PlanHash = InboundSyncPlanner.ComputePlanHash(actions);

                // Snapshot data (never Jellyfin mutations) is refreshed in Shadow Mode too.
                await PersistObservationsAsync(plans, full, now, cancellationToken).ConfigureAwait(false);

                if (config.ShadowMode)
                {
                    await RecordShadowAsync(actions, full, targets.Select(t => t.KeycloakSub).ToHashSet(StringComparer.Ordinal), cancellationToken).ConfigureAwait(false);
                    return result;
                }

                if (actions.Count == 0)
                {
                    return result;
                }

                if (InboundSyncPlanner.ShouldTrip(actions, _links.All.Count, config, state.CircuitBreaker.RecentDestructive, now, out var reason))
                {
                    result.BreakerTripped = true;
                    await TripBreakerAsync(actions, reason!, cancellationToken).ConfigureAwait(false);
                    return result;
                }

                if (!await ConnectionStillValidAsync(snapshot, cancellationToken).ConfigureAwait(false))
                {
                    result.Errors.Add("The Keycloak connection changed (or could not be re-verified) during the cycle; nothing was applied.");
                    return result;
                }

                if (cleanupActions.Count > 0)
                {
                    await ApplyPendingSeerrCleanupsAsync(cleanupActions, result, cancellationToken).ConfigureAwait(false);
                }

                foreach (var (link, plan, _, _) in plans)
                {
                    if (plan.DeletionCancelled)
                    {
                        await _links.UpdateAsync(link.JellyfinUserId, l => { l.KeycloakDeletedConfirmedUtc = null; l.PendingDeleteAfterUtc = null; }, cancellationToken).ConfigureAwait(false);
                    }

                    foreach (var action in plan.Actions)
                    {
                        if (!await ApplyAsync(action, config, snapshot, result, cancellationToken).ConfigureAwait(false))
                        {
                            // A refused or failed step stops the rest of this user's plan (e.g. no Seerr revoke after a refused disable).
                            break;
                        }
                    }
                }

                if (full)
                {
                    await _state.UpdateAsync(s => s.PendingActions.Clear(), cancellationToken).ConfigureAwait(false);
                }

                return result;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "KeycloakSync: sync cycle {Trigger} failed.", trigger);
                result.Errors.Add(ex.Message);
                return result;
            }
            finally
            {
                if (full && _state.LoadError is null)
                {
                    try
                    {
                        await _state.UpdateAsync(
                            s =>
                            {
                                s.LastReconcileUtc = now;
                                s.LastReconcileError = result.Errors.Count == 0 ? null : result.Errors[0];
                            },
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException)
                    {
                        _logger.LogError(ex, "KeycloakSync: could not record the reconcile outcome.");
                    }
                }
            }
        }
        finally
        {
            _cycleGate.Release();
        }
    }

    private async Task<(UserSyncPlan Plan, GuardEvaluation? Eval, KeycloakUser? User)> ObserveAndPlanAsync(
        LinkRecord link,
        User jfUser,
        bool issuerVerified,
        ISet<string>? webhookConfirmedDeletes,
        SyncState state,
        ConnectionSnapshot snapshot,
        PluginConfiguration config,
        DateTime now,
        SyncCycleResult result,
        CancellationToken cancellationToken)
    {
        var input = new UserSyncInput
        {
            Link = link,
            JellyfinUsername = jfUser.Username,
            IsAdministrator = jfUser.HasPermission(PermissionKind.IsAdministrator),
            IsDisabled = jfUser.HasPermission(PermissionKind.IsDisabled),
            IssuerVerified = issuerVerified,
            DeletionConfirmedByWebhook = webhookConfirmedDeletes?.Contains(link.KeycloakSub) == true,
            NotFound = state.NotFound.TryGetValue(link.KeycloakSub, out var nf) ? nf : null,
            SeerrEnabled = _seerr.IsConfigured
        };

        GuardEvaluation? evaluation = null;
        var adminMetadataOnly = input.IsAdministrator && !link.ShouldSyncStatus(input.IsAdministrator);
        if (!link.InboundSuspended)
        {
            try
            {
                // One observation per subject per cycle: lookup and audit come from the same read.
                // Administrators with status sync off are still observed for fresh dashboard metadata,
                // while InboundSyncPlanner.Plan refuses any automatic change for them.
                var observed = await _guard.EvaluateObservedAsync(link.KeycloakSub, snapshot.Reader, cancellationToken).ConfigureAwait(false);
                input.LookupStatus = observed.Lookup.Status;
                input.KeycloakUser = observed.Lookup.User;
                if (observed.Lookup.Status is KeycloakLookupStatus.Error or KeycloakLookupStatus.OtherNotFound)
                {
                    var detail = observed.Lookup.Error ?? (observed.Lookup.HttpStatus is { } code ? "HTTP " + code : observed.Lookup.Status.ToString());
                    if (adminMetadataOnly)
                    {
                        result.Notes.Add($"{jfUser.Username}: administrator metadata lookup skipped ({observed.Lookup.Status}: {detail}).");
                    }
                    else
                    {
                        // A real cycle error: Admin Events must not advance their cursor past this subject.
                        result.Errors.Add($"{jfUser.Username}: Keycloak lookup was indeterminate ({observed.Lookup.Status}: {detail}).");
                    }
                }

                if (observed.Lookup.Status == KeycloakLookupStatus.Found)
                {
                    evaluation = observed.Evaluation;
                    if (!evaluation.RolesKnown)
                    {
                        // Unknown roles must never read as "role removed".
                        input.LookupStatus = KeycloakLookupStatus.Error;
                        if (adminMetadataOnly)
                        {
                            result.Notes.Add($"{jfUser.Username}: administrator roles could not be read ({string.Join("; ", evaluation.Blockers)}).");
                        }
                        else
                        {
                            result.Errors.Add($"{jfUser.Username}: roles could not be read ({string.Join("; ", evaluation.Blockers)}).");
                        }
                    }
                    else
                    {
                        input.HasJellyfinRole = evaluation.HasJellyfinRole;
                        input.HasSeerrRole = evaluation.HasSeerrRole;
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                input.LookupStatus = KeycloakLookupStatus.Error;
                if (adminMetadataOnly)
                {
                    result.Notes.Add($"{jfUser.Username}: administrator metadata lookup failed ({ex.Message}).");
                }
                else
                {
                    result.Errors.Add($"{jfUser.Username}: {ex.Message}");
                }
            }
        }

        var plan = InboundSyncPlanner.Plan(input, config, now);
        if (plan.Note is not null)
        {
            result.Notes.Add($"{jfUser.Username}: {plan.Note}");
        }

        return (plan, evaluation, input.KeycloakUser);
    }

    private async Task<ConnectionSnapshot?> CaptureConnectionAsync(SyncCycleResult result, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        OidcEndpoints endpoints;
        try
        {
            endpoints = await _discovery.GetAsync(true, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Skipped = true;
            result.Errors.Add("Keycloak discovery failed; sync skipped (fail closed): " + ex.Message);
            return null;
        }

        if (!endpoints.IssuerMatches)
        {
            result.Skipped = true;
            result.Errors.Add($"Issuer mismatch ({endpoints.Issuer} != {endpoints.ExpectedIssuer}); sync skipped.");
            return null;
        }

        var pinned = await _state.UpdateAsync(
            s =>
            {
                if (string.IsNullOrEmpty(s.PinnedIssuer))
                {
                    s.PinnedIssuer = endpoints.Issuer;
                }

                return s.PinnedIssuer;
            },
            cancellationToken).ConfigureAwait(false);

        if (!string.Equals(pinned, endpoints.Issuer, StringComparison.Ordinal))
        {
            result.Skipped = true;
            var message = $"Realm identity changed: pinned issuer {pinned}, Keycloak now reports {endpoints.Issuer}. Inbound sync halted; re-pin from the dashboard if intended.";
            result.Errors.Add(message);
            await _state.RaiseAlertAsync("critical", message, cancellationToken).ConfigureAwait(false);
            _audit.Write("sync.issuer_changed", message, "critical");
            return null;
        }

        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);

        // The Guard SPI reports the immutable realm id: pin it like the issuer, so a realm that was
        // deleted and recreated under the same name is never mistaken for the old one. Always a fresh
        // probe; once a realm id is pinned, a probe that cannot confirm it fails closed.
        var realm = await VerifyRealmIdAsync(config.EnableWebhooks || reader is GuardSpiKeycloakAdminClient, pinIfMissing: true, cancellationToken).ConfigureAwait(false);
        if (realm.Error is { } realmError)
        {
            result.Skipped = true;
            result.Errors.Add(realmError);
            if (realm.Changed)
            {
                await _state.RaiseAlertAsync("critical", realmError, cancellationToken).ConfigureAwait(false);
                _audit.Write("sync.realm_changed", realmError, "critical");
            }
            else
            {
                _audit.Write("sync.realm_unverified", realmError, "warning");
            }

            return null;
        }

        // Bind the reader to this exact, verified discovery result for the whole cycle.
        var fingerprint = ConfigFingerprint(config);
        var bound = reader is StandardKeycloakAdminClient standard ? standard.Bind(new KeycloakConnectionSnapshot(fingerprint, endpoints)) : reader;
        return new ConnectionSnapshot(fingerprint, endpoints.Issuer, endpoints.AdminRealmBaseUrl, endpoints.RealmBaseUrl, bound);
    }

    // Requires a discovery result that actually re-verified (fetched, issuer matching, same endpoints);
    // an unfinished, failed or unverified discovery is never accepted.
    private async Task<bool> ConnectionStillValidAsync(ConnectionSnapshot snapshot, CancellationToken cancellationToken)
    {
        if (!string.Equals(ConfigFingerprint(Plugin.Config), snapshot.ConfigFingerprint, StringComparison.Ordinal))
        {
            return false;
        }

        OidcEndpoints endpoints;
        try
        {
            // Never the cache: a discovery failure or issuer change since planning must be seen now.
            endpoints = await _discovery.GetTrustedAsync(forceRefresh: true, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "KeycloakSync: could not re-verify Keycloak discovery before applying; nothing is applied.");
            return false;
        }

        if (!endpoints.IssuerMatches
            || !string.Equals(endpoints.Issuer, snapshot.Issuer, StringComparison.Ordinal)
            || !string.Equals(endpoints.AdminRealmBaseUrl, snapshot.AdminRealmBaseUrl, StringComparison.Ordinal)
            || !string.Equals(endpoints.RealmBaseUrl, snapshot.RealmBaseUrl, StringComparison.Ordinal))
        {
            return false;
        }

        var realm = await VerifyRealmIdAsync(false, pinIfMissing: false, cancellationToken).ConfigureAwait(false);
        if (realm.Error is not null)
        {
            _logger.LogWarning("KeycloakSync: realm identity could not be re-verified before applying; nothing is applied: {Reason}", realm.Error);
            return false;
        }

        return true;
    }

    // Fresh (uncached) Guard SPI probe of the immutable realm id. Probes when the Guard SPI is in use or a
    // realm id is already pinned; with a pin, a failed probe or a missing realm id is an error (fail closed).
    private async Task<(string? Error, bool Changed)> VerifyRealmIdAsync(bool guardInUse, bool pinIfMissing, CancellationToken cancellationToken)
    {
        var pinned = (await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).PinnedRealmId;
        var hasPin = !string.IsNullOrEmpty(pinned);
        if (!guardInUse && !hasPin)
        {
            return (null, false);
        }

        string? realmId;
        string detail;
        try
        {
            var probe = await _router.DetectGuardSpiAsync(true, cancellationToken).ConfigureAwait(false);
            realmId = probe.Health?.RealmId;
            detail = probe.Status + (string.IsNullOrEmpty(probe.Detail) ? string.Empty : ": " + probe.Detail);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            realmId = null;
            detail = ex.Message;
        }

        if (string.IsNullOrEmpty(realmId))
        {
            return hasPin
                ? ($"Realm identity unverified: realm id {pinned} is pinned but a fresh Guard SPI probe reported none ({detail}). Inbound sync halted (fail closed).", false)
                : (null, false);
        }

        if (!hasPin && pinIfMissing)
        {
            pinned = await _state.PinRealmIdAsync(realmId, cancellationToken).ConfigureAwait(false);
        }

        if (!string.IsNullOrEmpty(pinned) && !string.Equals(pinned, realmId, StringComparison.Ordinal))
        {
            return ($"Realm identity changed: pinned realm id {pinned}, the Guard SPI now reports {realmId}. Inbound sync halted; re-pin from the dashboard if intended.", true);
        }

        return (null, false);
    }

    private async Task<List<PlannedAction>> PlanPendingSeerrCleanupsAsync(DateTime now, CancellationToken cancellationToken)
    {
        var pending = await _mutations.GetPendingSeerrCleanupsAsync(cancellationToken).ConfigureAwait(false);
        return pending.Select(p => new PlannedAction
        {
            Kind = SyncActionKind.SeerrDelete,
            JellyfinUserId = p.JellyfinUserId,
            JellyfinUsername = p.Username ?? string.Empty,
            KeycloakSub = string.Empty,
            Reason = $"Pending Seerr cleanup of a deleted Jellyfin user ({p.Attempts} failed attempt(s) so far).",
            PlannedAtUtc = now,
            PendingCleanup = true
        }).ToList();
    }

    private async Task ApplyPendingSeerrCleanupsAsync(IReadOnlyCollection<PlannedAction> cleanups, SyncCycleResult result, CancellationToken cancellationToken)
    {
        var current = Plugin.Config;
        if (current.ShadowMode || !current.EnableInboundSync)
        {
            result.Notes.Add("Pending Seerr cleanups not applied: Shadow Mode is on or inbound sync is off.");
            return;
        }

        try
        {
            var done = await _mutations.RetryPendingSeerrCleanupsAsync(cleanups.Select(c => c.JellyfinUserId).ToList(), cancellationToken).ConfigureAwait(false);
            foreach (var action in cleanups.Where(c => done.Any(d => d.JellyfinUserId == c.JellyfinUserId)))
            {
                await RecordDestructiveAsync(action, cancellationToken).ConfigureAwait(false);
                result.Applied.Add($"SeerrDelete {action.JellyfinUsername}: pending cleanup done");
            }

            foreach (var action in cleanups.Where(c => !done.Any(d => d.JellyfinUserId == c.JellyfinUserId)))
            {
                result.Notes.Add($"SeerrDelete {action.JellyfinUsername}: pending cleanup not completed (still failing and kept for retry, or dropped because the Jellyfin user still exists).");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Errors.Add("Seerr cleanup retry: " + ex.Message);
        }
    }

    private async Task PersistObservationsAsync(List<(LinkRecord Link, UserSyncPlan Plan, GuardEvaluation? Eval, KeycloakUser? User)> plans, bool full, DateTime now, CancellationToken cancellationToken)
    {
        foreach (var (link, _, eval, user) in plans)
        {
            if (user is null && eval is null)
            {
                continue;
            }

            await _links.UpdateAsync(
                link.JellyfinUserId,
                l =>
                {
                    if (user is not null)
                    {
                        l.KeycloakUsername = string.IsNullOrEmpty(user.Username) ? l.KeycloakUsername : user.Username;
                        l.KeycloakEmail = user.Email;
                        l.KeycloakEnabled = user.Enabled;
                    }

                    if (eval is not null)
                    {
                        if (eval.RolesKnown)
                        {
                            l.HasJellyfinRole = eval.HasJellyfinRole;
                            l.HasSeerrRole = eval.HasSeerrRole;
                        }

                        l.MediaOnly = eval.Eligible;
                        l.EligibilityBlockers = eval.Blockers.ToList();
                    }

                    l.LastSyncedUtc = now;
                },
                cancellationToken).ConfigureAwait(false);
        }

        await _state.UpdateAsync(
            s =>
            {
                foreach (var (link, plan, _, _) in plans)
                {
                    if (plan.NotFound is null)
                    {
                        s.NotFound.Remove(link.KeycloakSub);
                    }
                    else
                    {
                        s.NotFound[link.KeycloakSub] = plan.NotFound;
                    }
                }

                if (full)
                {
                    var linked = _links.All.Select(l => l.KeycloakSub).ToHashSet(StringComparer.Ordinal);
                    foreach (var stale in s.NotFound.Keys.Where(k => !linked.Contains(k)).ToList())
                    {
                        s.NotFound.Remove(stale);
                    }
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task RecordShadowAsync(List<PlannedAction> actions, bool full, HashSet<string> examined, CancellationToken cancellationToken)
    {
        await _state.UpdateAsync(
            s =>
            {
                if (full)
                {
                    s.PendingActions.Clear();
                }
                else
                {
                    s.PendingActions.RemoveAll(a => examined.Contains(a.KeycloakSub));
                }

                s.PendingActions.AddRange(actions);
            },
            cancellationToken).ConfigureAwait(false);

        foreach (var action in actions)
        {
            _audit.Write("shadow." + action.Kind.ToString().ToLowerInvariant(), "Would " + action.Kind + ": " + action.Reason, "info", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub, shadow: true);
        }
    }

    private async Task TripBreakerAsync(List<PlannedAction> actions, string reason, CancellationToken cancellationToken)
    {
        var hash = InboundSyncPlanner.ComputePlanHash(actions);
        var message = "Circuit breaker tripped: " + reason + " Nothing was changed and sync is paused; review the halted plan and approve it in the dashboard.";
        await _state.UpdateAsync(
            s =>
            {
                s.CircuitBreaker.Tripped = true;
                s.CircuitBreaker.TrippedAtUtc = _time.GetUtcNow().UtcDateTime;
                s.CircuitBreaker.Reason = reason;
                s.CircuitBreaker.HaltedActions = actions.ToList();
                s.CircuitBreaker.HaltedPlanHash = hash;
            },
            cancellationToken).ConfigureAwait(false);
        await _state.RaiseAlertAsync("critical", message, cancellationToken).ConfigureAwait(false);
        _audit.Write("breaker.tripped", message + " Plan " + hash + ".", "critical");
    }

    // Apply-time revalidation: the plan is stale when anything it was built on changed.
    private async Task<string?> RevalidateForApplyAsync(PlannedAction action, PluginConfiguration config, ConnectionSnapshot snapshot, CancellationToken cancellationToken)
    {
        var current = Plugin.Config;
        if (!current.EnableInboundSync || current.ShadowMode || !ReferenceEquals(current, config) && (current.EnableInboundHardDelete != config.EnableInboundHardDelete || current.SeerrDeleteOnRoleRemoval != config.SeerrDeleteOnRoleRemoval))
        {
            return "enforcement settings changed";
        }

        if (!await ConnectionStillValidAsync(snapshot, cancellationToken).ConfigureAwait(false))
        {
            return "the Keycloak connection changed or could not be re-verified";
        }

        var link = _links.GetByJellyfinUserId(action.JellyfinUserId);
        if (link is null)
        {
            return "the link was removed";
        }

        if (!string.Equals(link.KeycloakSub, action.KeycloakSub, StringComparison.Ordinal))
        {
            return "the link now points to another Keycloak user";
        }

        if (link.Revision != action.LinkRevision)
        {
            return $"the link changed since planning (revision {action.LinkRevision} -> {link.Revision})";
        }

        if (link.InboundSuspended)
        {
            return "inbound enforcement is suspended for this account";
        }

        var user = _userManager.GetUserById(action.JellyfinUserId);
        if (user is null)
        {
            return "the Jellyfin user no longer exists";
        }

        var isAdmin = user.HasPermission(PermissionKind.IsAdministrator);
        var adminStatusAction = action.Kind is SyncActionKind.Disable or SyncActionKind.Enable;
        if (isAdmin && (!adminStatusAction || link.SyncStatusFromKeycloak != true))
        {
            return "the Jellyfin user is an administrator";
        }

        if (!link.ShouldSyncStatus(isAdmin))
        {
            return "automatic status sync is off for this account";
        }

        if (!string.Equals(user.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal))
        {
            return "the Jellyfin user is no longer on Keycloak sign-in";
        }

        if (action.Kind == SyncActionKind.Delete && !current.EnableInboundHardDelete)
        {
            return "inbound hard delete is off";
        }

        if (action.Kind is SyncActionKind.SeerrGrant or SyncActionKind.SeerrRevoke or SyncActionKind.SeerrDelete && !_seerr.IsConfigured)
        {
            return "Seerr sync is off";
        }

        if (action.Kind == SyncActionKind.SeerrDelete && !current.SeerrDeleteOnRoleRemoval)
        {
            return "Seerr delete-on-removal is off";
        }

        return null;
    }

    private async Task RecordDestructiveAsync(PlannedAction action, CancellationToken cancellationToken)
    {
        if (!action.IsDestructive)
        {
            return;
        }

        var at = _time.GetUtcNow().UtcDateTime;
        var windowStart = at - InboundSyncPlanner.BreakerWindow(Plugin.Config);
        await _state.UpdateAsync(
            s =>
            {
                s.CircuitBreaker.RecentDestructive.RemoveAll(r => r.AtUtc < windowStart);
                s.CircuitBreaker.RecentDestructive.Add(new BreakerWindowEntry { AtUtc = at, Kind = action.Kind, KeycloakSub = action.KeycloakSub });
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> ApplyAsync(PlannedAction action, PluginConfiguration config, ConnectionSnapshot snapshot, SyncCycleResult result, CancellationToken cancellationToken)
    {
        var stale = await RevalidateForApplyAsync(action, config, snapshot, cancellationToken).ConfigureAwait(false);
        if (stale is not null)
        {
            result.Notes.Add($"{action.Kind} {action.JellyfinUsername}: not applied, {stale}.");
            _audit.Write("sync.stale_plan", $"{action.Kind} not applied: {stale}.", "warning", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub);
            return false;
        }

        // Passed into the locked mutation, which re-reads the link and the user under the per-user lock.
        var expected = new MutationExpectation(action.KeycloakSub, action.LinkRevision);
        try
        {
            MutationResult? outcome = null;
            switch (action.Kind)
            {
                case SyncActionKind.Disable:
                    outcome = await _mutations.DisableAsync(action.JellyfinUserId, action.Reason, expected, cancellationToken).ConfigureAwait(false);
                    if (StaleUnderLock(action, outcome, result))
                    {
                        return false;
                    }

                    if (!outcome.Success)
                    {
                        result.Errors.Add($"Disable {action.JellyfinUsername}: {outcome.Message}");
                        return false;
                    }

                    await RecordDestructiveAsync(action, cancellationToken).ConfigureAwait(false);
                    await RevokeSeerrIfAnyAsync(action, config, cancellationToken).ConfigureAwait(false);
                    break;
                case SyncActionKind.Enable:
                    outcome = await _mutations.EnableAsync(action.JellyfinUserId, action.Reason, expected, cancellationToken).ConfigureAwait(false);
                    if (StaleUnderLock(action, outcome, result))
                    {
                        return false;
                    }

                    break;
                case SyncActionKind.ScheduleDelete:
                    outcome = await _mutations.DisableAsync(action.JellyfinUserId, action.Reason, expected, cancellationToken).ConfigureAwait(false);
                    if (StaleUnderLock(action, outcome, result))
                    {
                        return false;
                    }

                    if (!outcome.Success)
                    {
                        // No deadline and no Seerr revoke when the disable itself was refused.
                        result.Errors.Add($"ScheduleDelete {action.JellyfinUsername}: {outcome.Message}");
                        return false;
                    }

                    await RecordDestructiveAsync(action, cancellationToken).ConfigureAwait(false);
                    var grace = TimeSpan.FromDays(Math.Clamp(config.DeleteGracePeriodDays, 0, 90));
                    var confirmedAt = _time.GetUtcNow().UtcDateTime;
                    await _links.UpdateAsync(action.JellyfinUserId, l => { l.KeycloakDeletedConfirmedUtc = confirmedAt; l.PendingDeleteAfterUtc = confirmedAt + grace; }, cancellationToken).ConfigureAwait(false);
                    await RevokeSeerrIfAnyAsync(action, config, cancellationToken).ConfigureAwait(false);
                    break;
                case SyncActionKind.Delete:
                    outcome = await _mutations.DeleteAsync(action.JellyfinUserId, action.Reason, _seerr.IsConfigured, expected, cancellationToken).ConfigureAwait(false);
                    if (StaleUnderLock(action, outcome, result))
                    {
                        return false;
                    }

                    if (!outcome.Success)
                    {
                        result.Errors.Add($"Delete {action.JellyfinUsername}: {outcome.Message}");
                        return false;
                    }

                    await RecordDestructiveAsync(action, cancellationToken).ConfigureAwait(false);
                    break;
                case SyncActionKind.SeerrGrant:
                    var link = _links.GetByJellyfinUserId(action.JellyfinUserId);
                    var granted = await _seerr.GrantAsync(action.JellyfinUserId, link?.SeerrUserId, cancellationToken).ConfigureAwait(false);
                    if (granted is not null)
                    {
                        await _links.UpdateAsync(action.JellyfinUserId, l => { l.SeerrUserId = granted.Id; l.SeerrRevokedByPlugin = false; }, cancellationToken).ConfigureAwait(false);
                        _audit.Write("seerr.granted", $"Seerr access granted (user {granted.Id}).", "info", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub);
                    }

                    break;
                case SyncActionKind.SeerrRevoke:
                    await RevokeSeerrIfAnyAsync(action, config, cancellationToken).ConfigureAwait(false);
                    break;
                case SyncActionKind.SeerrDelete:
                    // Revalidated under the per-user lock (link, sub, revision, provider, admin) right
                    // before Seerr is called: a relink or revert since planning refuses the delete.
                    outcome = await _mutations.DeleteSeerrUserAsync(action.JellyfinUserId, action.Reason, expected, cancellationToken).ConfigureAwait(false);
                    if (StaleUnderLock(action, outcome, result))
                    {
                        return false;
                    }

                    if (!outcome.Success)
                    {
                        result.Errors.Add($"SeerrDelete {action.JellyfinUsername}: {outcome.Message}");
                        return false;
                    }

                    if (outcome.Changed)
                    {
                        await RecordDestructiveAsync(action, cancellationToken).ConfigureAwait(false);
                    }

                    break;
            }

            result.Applied.Add($"{action.Kind} {action.JellyfinUsername}: {outcome?.Message ?? "done"}");
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Errors.Add($"{action.Kind} {action.JellyfinUsername}: {ex.Message}");
            _audit.Write("sync.error", $"{action.Kind} failed: {ex.Message}", "warning", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub);
            return false;
        }
    }

    private static bool StaleUnderLock(PlannedAction action, MutationResult outcome, SyncCycleResult result)
    {
        if (!outcome.Stale)
        {
            return false;
        }

        result.Notes.Add($"{action.Kind} {action.JellyfinUsername}: not applied, {outcome.Message}");
        return true;
    }

    private async Task RevokeSeerrIfAnyAsync(PlannedAction action, PluginConfiguration config, CancellationToken cancellationToken)
    {
        if (!_seerr.IsConfigured)
        {
            return;
        }

        if (_userManager.GetUserById(action.JellyfinUserId)?.HasPermission(PermissionKind.IsAdministrator) == true)
        {
            return;
        }

        var link = _links.GetByJellyfinUserId(action.JellyfinUserId);
        if (link is null || link.SeerrRevokedByPlugin)
        {
            return;
        }

        var seerrUser = await _seerr.FindByJellyfinIdAsync(action.JellyfinUserId, link.SeerrUserId, cancellationToken).ConfigureAwait(false);
        if (seerrUser is null)
        {
            return;
        }

        if (SeerrSyncClient.IsProtected(seerrUser))
        {
            _audit.Write("seerr.refused", $"Seerr user {seerrUser.Id} is an admin or has no explicit permissions; not revoked.", "warning", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub);
            return;
        }

        if (config.SeerrDeleteOnRoleRemoval && action.Kind == SyncActionKind.SeerrRevoke)
        {
            await _seerr.DeleteAsync(seerrUser.Id, action.JellyfinUserId, cancellationToken).ConfigureAwait(false);
            await _links.UpdateAsync(action.JellyfinUserId, l => { l.SeerrUserId = null; l.SeerrRevokedByPlugin = false; }, cancellationToken).ConfigureAwait(false);
            return;
        }

        await _seerr.SetPermissionsAsync(seerrUser.Id, 0, action.JellyfinUserId, cancellationToken).ConfigureAwait(false);
        await _links.UpdateAsync(action.JellyfinUserId, l => { l.SeerrUserId = seerrUser.Id; l.SeerrRevokedByPlugin = true; }, cancellationToken).ConfigureAwait(false);
        _audit.Write("seerr.revoked", $"Seerr permissions set to 0 (user {seerrUser.Id}).", "warning", action.JellyfinUserId, action.JellyfinUsername, action.KeycloakSub);
    }
}
