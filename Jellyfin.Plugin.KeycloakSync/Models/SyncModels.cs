using System;
using System.Collections.Generic;

namespace Jellyfin.Plugin.KeycloakSync.Models;

/// <summary>Kinds of inbound sync actions.</summary>
public enum SyncActionKind
{
    /// <summary>Disable the Jellyfin user and end its sessions (devices kept).</summary>
    Disable,

    /// <summary>Re-enable a user the plugin disabled.</summary>
    Enable,

    /// <summary>Confirmed Keycloak deletion: disable now and schedule deletion after the grace period.</summary>
    ScheduleDelete,

    /// <summary>Delete the Jellyfin user (full teardown).</summary>
    Delete,

    /// <summary>Import the user into Seerr or restore its permissions.</summary>
    SeerrGrant,

    /// <summary>Set the Seerr user's permissions to 0.</summary>
    SeerrRevoke,

    /// <summary>Delete the Seerr user.</summary>
    SeerrDelete
}

/// <summary>An action inbound sync plans for one linked user.</summary>
public sealed class PlannedAction
{
    /// <summary>Gets or sets the action.</summary>
    public SyncActionKind Kind { get; set; }

    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Jellyfin username at planning time.</summary>
    public string JellyfinUsername { get; set; } = string.Empty;

    /// <summary>Gets or sets the Keycloak user id.</summary>
    public string KeycloakSub { get; set; } = string.Empty;

    /// <summary>Gets or sets why the action is planned.</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary>Gets or sets when the action was planned.</summary>
    public DateTime PlannedAtUtc { get; set; }

    /// <summary>Gets or sets the link revision the action was planned against (stale plans are refused).</summary>
    public long LinkRevision { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether this is a persisted Seerr cleanup of an already deleted
    /// Jellyfin user (no link any more). Planned, previewed and counted like any other deletion.
    /// </summary>
    public bool PendingCleanup { get; set; }

    /// <summary>Gets a value indicating whether the action is destructive (counts toward the circuit breaker).</summary>
    public bool IsDestructive => Kind is SyncActionKind.Disable or SyncActionKind.ScheduleDelete or SyncActionKind.Delete or SyncActionKind.SeerrDelete;

    /// <summary>Gets a value indicating whether the action deletes something.</summary>
    public bool IsDeletion => Kind is SyncActionKind.Delete or SyncActionKind.SeerrDelete;

    /// <summary>Gets a value indicating whether the action mutates the Jellyfin user (counts toward the breaker).</summary>
    public bool IsJellyfinMutation => Kind is SyncActionKind.Disable or SyncActionKind.ScheduleDelete or SyncActionKind.Delete or SyncActionKind.Enable;

    /// <summary>Gets the dedupe key.</summary>
    public string Key => $"{KeycloakSub}|{Kind}";

    /// <summary>Gets the canonical line hashed into a plan hash.</summary>
    public string CanonicalLine => string.Join(
        "|",
        Kind.ToString(),
        JellyfinUserId.ToString("N", System.Globalization.CultureInfo.InvariantCulture),
        KeycloakSub,
        LinkRevision.ToString(System.Globalization.CultureInfo.InvariantCulture));
}

/// <summary>404 observations of one linked Keycloak id.</summary>
public sealed class NotFoundObservation
{
    /// <summary>Gets or sets the first observation.</summary>
    public DateTime FirstSeenUtc { get; set; }

    /// <summary>Gets or sets the latest observation.</summary>
    public DateTime LastSeenUtc { get; set; }

    /// <summary>Gets or sets the number of observations.</summary>
    public int Count { get; set; }
}

/// <summary>Circuit breaker state.</summary>
public sealed class CircuitBreakerState
{
    /// <summary>Gets or sets a value indicating whether the breaker is tripped.</summary>
    public bool Tripped { get; set; }

    /// <summary>Gets or sets when it tripped.</summary>
    public DateTime? TrippedAtUtc { get; set; }

    /// <summary>Gets or sets why it tripped.</summary>
    public string? Reason { get; set; }

    /// <summary>Gets or sets the halted actions.</summary>
    public List<PlannedAction> HaltedActions { get; set; } = new();

    /// <summary>Gets or sets the hash of the halted plan; APPROVE must quote it exactly.</summary>
    public string? HaltedPlanHash { get; set; }

    /// <summary>Gets or sets destructive actions applied recently (rolling breaker window).</summary>
    public List<BreakerWindowEntry> RecentDestructive { get; set; } = new();
}

/// <summary>One destructive action counted in the breaker's rolling window.</summary>
public sealed class BreakerWindowEntry
{
    /// <summary>Gets or sets when it was applied.</summary>
    public DateTime AtUtc { get; set; }

    /// <summary>Gets or sets the action kind.</summary>
    public SyncActionKind Kind { get; set; }

    /// <summary>Gets or sets the Keycloak id.</summary>
    public string KeycloakSub { get; set; } = string.Empty;
}

/// <summary>A Seerr cleanup that failed and is retried by later cycles.</summary>
public sealed class PendingSeerrCleanup
{
    /// <summary>Gets or sets the (deleted) Jellyfin user id.</summary>
    public Guid JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Seerr user id, when known.</summary>
    public int? SeerrUserId { get; set; }

    /// <summary>Gets or sets the Jellyfin username (for the audit log).</summary>
    public string? Username { get; set; }

    /// <summary>Gets or sets the number of failed attempts.</summary>
    public int Attempts { get; set; }

    /// <summary>Gets or sets the last error.</summary>
    public string? LastError { get; set; }

    /// <summary>Gets or sets when it was first queued.</summary>
    public DateTime QueuedUtc { get; set; }
}

/// <summary>A persistent dashboard banner.</summary>
public sealed class DashboardAlert
{
    /// <summary>Gets or sets the id.</summary>
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>Gets or sets the severity (<c>info</c>, <c>warning</c>, <c>critical</c>).</summary>
    public string Severity { get; set; } = "warning";

    /// <summary>Gets or sets the message.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets when it was raised.</summary>
    public DateTime RaisedAtUtc { get; set; }
}

/// <summary>On-disk shape of <c>sync-state.json</c>.</summary>
public sealed class SyncState
{
    /// <summary>The current schema version.</summary>
    public const int CurrentSchemaVersion = 1;

    /// <summary>Gets or sets the schema version.</summary>
    public int SchemaVersion { get; set; } = CurrentSchemaVersion;

    /// <summary>Gets or sets the issuer pinned on first successful discovery.</summary>
    public string? PinnedIssuer { get; set; }

    /// <summary>Gets or sets the immutable Keycloak realm id, pinned once learned (Guard SPI health or realm metadata).</summary>
    public string? PinnedRealmId { get; set; }

    /// <summary>Gets or sets the Admin Events high-water mark (Keycloak event <c>time</c>, epoch ms).</summary>
    public long AdminEventsHighWaterMs { get; set; }

    /// <summary>Gets or sets recently processed Admin Event ids (bounded).</summary>
    public List<string> SeenEventIds { get; set; } = new();

    /// <summary>Gets or sets 404 observations keyed by Keycloak id.</summary>
    public Dictionary<string, NotFoundObservation> NotFound { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Gets or sets the Shadow Mode preview queue.</summary>
    public List<PlannedAction> PendingActions { get; set; } = new();

    /// <summary>Gets or sets the circuit breaker state.</summary>
    public CircuitBreakerState CircuitBreaker { get; set; } = new();

    /// <summary>Gets or sets persistent dashboard alerts.</summary>
    public List<DashboardAlert> Alerts { get; set; } = new();

    /// <summary>Gets or sets the last full reconcile.</summary>
    public DateTime? LastReconcileUtc { get; set; }

    /// <summary>Gets or sets the last successful Admin Events poll.</summary>
    public DateTime? LastAdminEventsPollUtc { get; set; }

    /// <summary>Gets or sets the last Admin Events error.</summary>
    public string? LastAdminEventsError { get; set; }

    /// <summary>Gets or sets the last verified webhook.</summary>
    public DateTime? LastWebhookUtc { get; set; }

    /// <summary>Gets or sets the last reconcile error.</summary>
    public string? LastReconcileError { get; set; }

    /// <summary>Gets or sets Seerr cleanups to retry.</summary>
    public List<PendingSeerrCleanup> PendingSeerrCleanups { get; set; } = new();
}

/// <summary>One audit log line.</summary>
public sealed class AuditEntry
{
    /// <summary>Gets or sets the timestamp.</summary>
    public DateTime TimeUtc { get; set; }

    /// <summary>Gets or sets the severity (<c>info</c>, <c>warning</c>, <c>critical</c>).</summary>
    public string Severity { get; set; } = "info";

    /// <summary>Gets or sets the event name, e.g. <c>auth.refused</c>.</summary>
    public string Event { get; set; } = string.Empty;

    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid? JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Jellyfin or typed username.</summary>
    public string? Username { get; set; }

    /// <summary>Gets or sets the Keycloak id.</summary>
    public string? KeycloakSub { get; set; }

    /// <summary>Gets or sets a human-readable message.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the entry describes a Shadow Mode (not applied) action.</summary>
    public bool Shadow { get; set; }
}
