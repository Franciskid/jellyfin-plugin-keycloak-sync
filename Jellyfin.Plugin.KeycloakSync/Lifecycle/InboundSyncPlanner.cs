using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>Everything the planner needs to know about one linked user. Plain data, for tests.</summary>
public sealed class UserSyncInput
{
    /// <summary>Gets or sets the link.</summary>
    public LinkRecord Link { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether the Jellyfin user exists.</summary>
    public bool JellyfinUserExists { get; set; } = true;

    /// <summary>Gets or sets the Jellyfin username.</summary>
    public string JellyfinUsername { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the Jellyfin user is an administrator.</summary>
    public bool IsAdministrator { get; set; }

    /// <summary>Gets or sets a value indicating whether the Jellyfin user is disabled.</summary>
    public bool IsDisabled { get; set; }

    /// <summary>Gets or sets the Keycloak lookup status.</summary>
    public KeycloakLookupStatus LookupStatus { get; set; }

    /// <summary>Gets or sets the Keycloak user.</summary>
    public KeycloakUser? KeycloakUser { get; set; }

    /// <summary>Gets or sets a value indicating whether the Jellyfin role is effective.</summary>
    public bool HasJellyfinRole { get; set; }

    /// <summary>Gets or sets a value indicating whether the Seerr role is effective.</summary>
    public bool HasSeerrRole { get; set; }

    /// <summary>Gets or sets a value indicating whether the realm's issuer matches the pinned issuer.</summary>
    public bool IssuerVerified { get; set; }

    /// <summary>Gets or sets a value indicating whether a verified Guard SPI webhook confirmed the deletion.</summary>
    public bool DeletionConfirmedByWebhook { get; set; }

    /// <summary>Gets or sets the previous 404 observations.</summary>
    public NotFoundObservation? NotFound { get; set; }

    /// <summary>Gets or sets a value indicating whether Seerr sync is on and configured.</summary>
    public bool SeerrEnabled { get; set; }
}

/// <summary>What the planner decided for one user.</summary>
public sealed class UserSyncPlan
{
    /// <summary>Gets or sets the actions.</summary>
    public List<PlannedAction> Actions { get; set; } = new();

    /// <summary>Gets or sets the 404 observation to store (null = clear).</summary>
    public NotFoundObservation? NotFound { get; set; }

    /// <summary>Gets or sets a value indicating whether the deletion is now confirmed.</summary>
    public bool DeletionConfirmed { get; set; }

    /// <summary>Gets or sets a value indicating whether a previously confirmed deletion was cancelled (user found again).</summary>
    public bool DeletionCancelled { get; set; }

    /// <summary>Gets or sets an explanatory note.</summary>
    public string? Note { get; set; }
}

/// <summary>
/// Pure decision logic of inbound (Keycloak to Jellyfin/Seerr) sync, plus the circuit breaker.
/// No I/O: every safeguard of plan §4.5 is testable here.
/// </summary>
public static class InboundSyncPlanner
{
    /// <summary>The server-side floor of the spacing between the two 404 observations.</summary>
    public static readonly TimeSpan MinimumNotFoundSpacing = TimeSpan.FromMinutes(5);

    /// <summary>Plans one user.</summary>
    /// <param name="input">The input.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The plan.</returns>
    public static UserSyncPlan Plan(UserSyncInput input, PluginConfiguration config, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(config);
        var plan = new UserSyncPlan { NotFound = input.NotFound };
        var link = input.Link;

        if (!input.JellyfinUserExists)
        {
            plan.Note = "Jellyfin user no longer exists.";
            return plan;
        }

        if (!link.ShouldSyncStatus(input.IsAdministrator))
        {
            plan.Note = input.IsAdministrator
                ? "Administrator: automatic status sync is off (opt in per user when another local backup admin remains)."
                : "Automatic status sync is turned off for this account.";
            return plan;
        }

        if (link.InboundSuspended)
        {
            plan.Note = "Inbound enforcement suspended for this account" + (string.IsNullOrEmpty(link.InboundSuspendedReason) ? "." : ": " + link.InboundSuspendedReason);
            return plan;
        }

        switch (input.LookupStatus)
        {
            case KeycloakLookupStatus.Found when input.KeycloakUser is not null:
                plan.NotFound = null;
                if (link.KeycloakDeletedConfirmedUtc is not null)
                {
                    plan.DeletionCancelled = true;
                }

                PlanFound(input, config, now, plan);
                return plan;

            case KeycloakLookupStatus.UserNotFound:
                PlanNotFound(input, config, now, plan);
                return plan;

            default:
                // Realm not found, 5xx, timeouts...: never treated as a deletion.
                plan.Note = "Keycloak state unknown (" + input.LookupStatus + "); nothing changed.";
                return plan;
        }
    }

    /// <summary>Evaluates the circuit breaker for one cycle on its own (no rolling window).</summary>
    /// <param name="actions">Every action planned in the cycle.</param>
    /// <param name="linkedUserCount">Number of linked users.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="reason">Why it trips.</param>
    /// <returns>Whether the batch must be halted.</returns>
    public static bool ShouldTrip(IReadOnlyCollection<PlannedAction> actions, int linkedUserCount, PluginConfiguration config, out string? reason)
        => ShouldTrip(actions, linkedUserCount, config, Array.Empty<BreakerWindowEntry>(), DateTime.UtcNow, out reason);

    /// <summary>
    /// Evaluates the circuit breaker: the cycle's destructive actions plus those already applied within the
    /// rolling window (so a stream of small targeted cycles cannot add up to a mass wipe). Seerr-only
    /// deletions count as deletions.
    /// </summary>
    /// <param name="actions">Every action planned in the cycle.</param>
    /// <param name="linkedUserCount">Number of linked users.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="recent">Destructive actions already applied.</param>
    /// <param name="now">The current time.</param>
    /// <param name="reason">Why it trips.</param>
    /// <returns>Whether the batch must be halted.</returns>
    public static bool ShouldTrip(IReadOnlyCollection<PlannedAction> actions, int linkedUserCount, PluginConfiguration config, IReadOnlyCollection<BreakerWindowEntry> recent, DateTime now, out string? reason)
    {
        ArgumentNullException.ThrowIfNull(actions);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(recent);
        reason = null;
        var windowStart = now - BreakerWindow(config);
        var inWindow = recent.Where(r => r.AtUtc >= windowStart).ToList();
        var deletes = actions.Count(a => a.IsDeletion) + inWindow.Count(r => r.Kind is SyncActionKind.Delete or SyncActionKind.SeerrDelete);
        var disables = actions.Count(a => a.Kind is SyncActionKind.Disable or SyncActionKind.ScheduleDelete)
            + inWindow.Count(r => r.Kind is SyncActionKind.Disable or SyncActionKind.ScheduleDelete);
        var maxDeletes = Math.Max(0, config.CircuitBreakerMaxDeletesPerCycle);
        var allowedDisables = Math.Max(Math.Max(1, config.CircuitBreakerMinDisableCount), linkedUserCount * Math.Clamp(config.CircuitBreakerMaxDisablePercent, 0, 100) / 100);
        var window = inWindow.Count > 0 ? $" (including {inWindow.Count} applied in the last {BreakerWindow(config).TotalMinutes:0} min)" : string.Empty;

        if (deletes > maxDeletes)
        {
            reason = $"{deletes} deletions{window} (limit {maxDeletes}).";
            return true;
        }

        if (disables > allowedDisables)
        {
            reason = $"{disables} of {linkedUserCount} linked users would be disabled{window} (limit {allowedDisables}).";
            return true;
        }

        return false;
    }

    /// <summary>Gets the breaker's rolling window.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The window.</returns>
    public static TimeSpan BreakerWindow(PluginConfiguration config)
        => TimeSpan.FromMinutes(Math.Clamp(config?.CircuitBreakerWindowMinutes ?? 60, 1, 7 * 24 * 60));

    /// <summary>Computes the hash an administrator must quote to approve a halted plan.</summary>
    /// <param name="actions">The halted actions.</param>
    /// <returns>Lower-case hex SHA-256.</returns>
    public static string ComputePlanHash(IEnumerable<PlannedAction> actions)
    {
        ArgumentNullException.ThrowIfNull(actions);
        var canonical = string.Join("\n", actions.Select(a => a.CanonicalLine).OrderBy(l => l, StringComparer.Ordinal));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static void PlanFound(UserSyncInput input, PluginConfiguration config, DateTime now, UserSyncPlan plan)
    {
        var link = input.Link;
        var kc = input.KeycloakUser!;
        var hasAccess = kc.Enabled && input.HasJellyfinRole;

        if (!hasAccess && !input.IsDisabled)
        {
            plan.Actions.Add(Action(SyncActionKind.Disable, input, now, !kc.Enabled ? "Disabled in Keycloak." : $"'{config.JellyfinUserRole}' role removed in Keycloak."));
        }
        else if (hasAccess && input.IsDisabled && link.DisabledByPlugin)
        {
            plan.Actions.Add(Action(SyncActionKind.Enable, input, now, "Keycloak access restored."));
        }

        if (input.IsAdministrator || !input.SeerrEnabled)
        {
            return;
        }

        var shouldHaveSeerr = hasAccess && input.HasSeerrRole;
        if (shouldHaveSeerr && (link.SeerrUserId is null || link.SeerrRevokedByPlugin))
        {
            plan.Actions.Add(Action(SyncActionKind.SeerrGrant, input, now, $"'{config.SeerrUserRole}' role present."));
        }
        else if (!shouldHaveSeerr && link.SeerrUserId is not null && !link.SeerrRevokedByPlugin)
        {
            plan.Actions.Add(Action(
                config.SeerrDeleteOnRoleRemoval ? SyncActionKind.SeerrDelete : SyncActionKind.SeerrRevoke,
                input,
                now,
                hasAccess ? $"'{config.SeerrUserRole}' role removed." : "Jellyfin access removed."));
        }
    }

    private static void PlanNotFound(UserSyncInput input, PluginConfiguration config, DateTime now, UserSyncPlan plan)
    {
        var link = input.Link;
        if (!input.IssuerVerified)
        {
            plan.Note = "404 ignored: realm identity not verified against the pinned issuer.";
            return;
        }

        var alreadyConfirmed = link.KeycloakDeletedConfirmedUtc is not null;
        var confirmed = alreadyConfirmed || input.DeletionConfirmedByWebhook;
        if (!confirmed)
        {
            var observation = input.NotFound is null
                ? new NotFoundObservation { FirstSeenUtc = now, LastSeenUtc = now, Count = 1 }
                : new NotFoundObservation { FirstSeenUtc = input.NotFound.FirstSeenUtc, LastSeenUtc = now, Count = input.NotFound.Count + 1 };
            plan.NotFound = observation;
            var configured = TimeSpan.FromMinutes(Math.Max(0, config.NotFoundConfirmationMinutes));
            var spacing = configured < MinimumNotFoundSpacing ? MinimumNotFoundSpacing : configured;
            confirmed = observation.Count >= 2 && now - observation.FirstSeenUtc >= spacing;
            if (!confirmed)
            {
                plan.Note = $"Keycloak user not found ({observation.Count} observation(s)); waiting for a second observation at least {spacing.TotalMinutes:0} min after the first.";
                return;
            }
        }

        plan.DeletionConfirmed = true;
        if (input.IsAdministrator)
        {
            // Opted-in administrators can be disabled when deleted in Keycloak, NEVER scheduled or deleted.
            if (!input.IsDisabled)
            {
                plan.Actions.Add(Action(SyncActionKind.Disable, input, now, "Deleted in Keycloak: administrator disabled (administrators are never deleted automatically)."));
            }

            return;
        }

        var grace = TimeSpan.FromDays(Math.Clamp(config.DeleteGracePeriodDays, 0, 90));
        if (!alreadyConfirmed)
        {
            if (config.EnableInboundHardDelete && grace == TimeSpan.Zero)
            {
                plan.Actions.Add(Action(SyncActionKind.Delete, input, now, "Deleted in Keycloak (grace period 0)."));
            }
            else
            {
                plan.Actions.Add(Action(SyncActionKind.ScheduleDelete, input, now, config.EnableInboundHardDelete
                    ? $"Deleted in Keycloak: disabled now, deleted after {grace.TotalDays:0} days."
                    : "Deleted in Keycloak: disabled (inbound hard delete is off)."));
            }

            return;
        }

        if (config.EnableInboundHardDelete && link.PendingDeleteAfterUtc is { } due && due <= now)
        {
            plan.Actions.Add(Action(SyncActionKind.Delete, input, now, "Grace period after Keycloak deletion ended."));
        }
        else if (!input.IsDisabled)
        {
            plan.Actions.Add(Action(SyncActionKind.Disable, input, now, "Deleted in Keycloak; kept disabled until the grace period ends."));
        }
    }

    private static PlannedAction Action(SyncActionKind kind, UserSyncInput input, DateTime now, string reason) => new()
    {
        Kind = kind,
        JellyfinUserId = input.Link.JellyfinUserId,
        JellyfinUsername = input.JellyfinUsername,
        KeycloakSub = input.Link.KeycloakSub,
        Reason = reason,
        PlannedAtUtc = now,
        LinkRevision = input.Link.Revision
    };
}
