using System;
using System.Collections.Generic;
using System.Linq;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>One named gate of an access decision.</summary>
/// <param name="Gate">The gate.</param>
/// <param name="Passed">Whether it passed.</param>
/// <param name="Detail">Why.</param>
public sealed record AccessGate(string Gate, bool Passed, string Detail);

/// <summary>
/// The single definition of the gates behind sign-in, password sync and account delete. The Dry-Run
/// simulator renders them and the admin API enforces the same ones, so the truth table never drifts
/// from what the plugin actually does.
/// </summary>
public static class AccessGates
{
    /// <summary>Gate name: outbound backend.</summary>
    public const string OutboundBackendGate = "Outbound backend available";

    /// <summary>Gate name: not an administrator.</summary>
    public const string NotAdministratorGate = "Not a Jellyfin administrator";

    /// <summary>Gate name: per-user password switch or initial window.</summary>
    public const string PasswordSwitchGate = "Per-user switch AllowPasswordSyncToKeycloak or initial-password window";

    /// <summary>Gate name: media-only audit.</summary>
    public const string MediaOnlyGate = "Media-only account (P0-6 audit)";

    /// <summary>Gates evaluated locally before any Keycloak call on sign-in.</summary>
    /// <param name="jfUser">The Jellyfin user.</param>
    /// <param name="link">Its link.</param>
    /// <returns>The gates.</returns>
    public static IReadOnlyList<AccessGate> LocalLogin(User? jfUser, LinkRecord? link)
    {
        var isAdmin = jfUser?.HasPermission(PermissionKind.IsAdministrator) == true;
        var isDisabled = jfUser?.HasPermission(PermissionKind.IsDisabled) == true;
        var onProvider = jfUser is not null && string.Equals(jfUser.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal);
        var gates = new List<AccessGate>
        {
            new("Jellyfin user linked", link is not null && jfUser is not null, jfUser is null ? "no linked Jellyfin user" : jfUser.Username),
            new("Not disabled in Jellyfin", !isDisabled, isDisabled ? (link?.DisabledByPlugin == true ? "disabled by Keycloak Sync: " + link.DisabledReason : "locked by Jellyfin or an administrator") : "ok"),
            new("On the Keycloak provider", onProvider, onProvider ? "ok" : "user signs in locally"),
            new("Inbound enforcement active", link?.InboundSuspended != true, link?.InboundSuspended == true ? "suspended: " + link.InboundSuspendedReason : "ok")
        };
        if (isAdmin)
        {
            gates.Add(new AccessGate("Administrator safeguards", true, "sign-in allowed when linked with another local break-glass admin; auto-disable/delete and outbound Keycloak writes stay blocked"));
        }

        return gates;
    }

    /// <summary>Gates evaluated against Keycloak on sign-in.</summary>
    /// <param name="kcUser">The Keycloak user.</param>
    /// <param name="hasJellyfinRole">Whether the Jellyfin role is effective.</param>
    /// <param name="config">The configuration.</param>
    /// <returns>The gates.</returns>
    public static IReadOnlyList<AccessGate> KeycloakLogin(KeycloakUser kcUser, bool hasJellyfinRole, PluginConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(kcUser);
        ArgumentNullException.ThrowIfNull(config);
        return new[]
        {
            new AccessGate("Enabled in Keycloak", kcUser.Enabled, kcUser.Enabled ? "ok" : "disabled"),
            new AccessGate("No pending required actions", kcUser.RequiredActions is not { Count: > 0 }, kcUser.RequiredActions is { Count: > 0 } ra ? string.Join(", ", ra) : "none"),
            new AccessGate($"Has '{config.JellyfinUserRole}' (effective)", hasJellyfinRole, hasJellyfinRole ? "ok" : "missing")
        };
    }

    /// <summary>Gates of pushing a Jellyfin password change to Keycloak.</summary>
    /// <param name="jfUser">The Jellyfin user.</param>
    /// <param name="link">Its link.</param>
    /// <param name="initialWindowOpen">Whether the single-use initial-password window is open.</param>
    /// <param name="mutator">The outbound backend.</param>
    /// <param name="evaluation">The media-only audit.</param>
    /// <returns>The gates.</returns>
    public static IReadOnlyList<AccessGate> PasswordSync(User? jfUser, LinkRecord? link, bool initialWindowOpen, MutatorResolution mutator, GuardEvaluation? evaluation)
    {
        ArgumentNullException.ThrowIfNull(mutator);
        var gates = new List<AccessGate> { new(OutboundBackendGate, mutator.Available, mutator.Reason) };
        gates.AddRange(PasswordSyncLocal(jfUser, link, initialWindowOpen));
        gates.Add(MediaOnly(evaluation, mutator));
        return gates;
    }

    /// <summary>
    /// The password-sync gates that need no network (administrator, per-user switch or initial window).
    /// <see cref="KeycloakAuthenticationProvider.ChangePassword"/> checks these first, then the full
    /// <see cref="PasswordSync"/> set — the exact gates the Dry-Run simulator renders.
    /// </summary>
    /// <param name="jfUser">The Jellyfin user.</param>
    /// <param name="link">Its link.</param>
    /// <param name="initialWindowOpen">Whether the single-use initial-password window is open.</param>
    /// <returns>The gates.</returns>
    public static IReadOnlyList<AccessGate> PasswordSyncLocal(User? jfUser, LinkRecord? link, bool initialWindowOpen)
    {
        var isAdmin = jfUser?.HasPermission(PermissionKind.IsAdministrator) == true;
        var allowed = link?.AllowPasswordSyncToKeycloak == true;
        return new[]
        {
            new AccessGate(NotAdministratorGate, !isAdmin, isAdmin ? "administrator" : "ok"),
            new AccessGate(
                PasswordSwitchGate,
                allowed || initialWindowOpen,
                allowed ? "switch on" : initialWindowOpen ? "single-use initial window open until " + link?.InitialPasswordDeadlineUtc?.ToString("u", System.Globalization.CultureInfo.InvariantCulture) : "off")
        };
    }

    /// <summary>Gates of deleting the Keycloak user when its Jellyfin user is deleted.</summary>
    /// <param name="jfUser">The Jellyfin user.</param>
    /// <param name="link">Its link.</param>
    /// <param name="mutator">The outbound backend.</param>
    /// <param name="evaluation">The media-only audit.</param>
    /// <returns>The gates.</returns>
    public static IReadOnlyList<AccessGate> AccountDelete(User? jfUser, LinkRecord? link, MutatorResolution mutator, GuardEvaluation? evaluation)
    {
        ArgumentNullException.ThrowIfNull(mutator);
        var isAdmin = jfUser?.HasPermission(PermissionKind.IsAdministrator) == true;
        return new[]
        {
            new AccessGate(OutboundBackendGate, mutator.Available, mutator.Reason),
            new AccessGate(NotAdministratorGate, !isAdmin, isAdmin ? "administrator" : "ok"),
            new AccessGate("Per-user switch AllowKeycloakDelete", link?.AllowKeycloakDelete == true, link?.AllowKeycloakDelete == true ? "on" : "off"),
            MediaOnly(evaluation, mutator)
        };
    }

    /// <summary>Gets the first failing gate, or null when all pass.</summary>
    /// <param name="gates">The gates.</param>
    /// <returns>The failure.</returns>
    public static AccessGate? FirstFailure(IEnumerable<AccessGate> gates) => gates.FirstOrDefault(g => !g.Passed);

    private static AccessGate MediaOnly(GuardEvaluation? evaluation, MutatorResolution mutator)
    {
        if (evaluation is null)
        {
            return new AccessGate(MediaOnlyGate, false, "not evaluated");
        }

        var detail = evaluation.Eligible
            ? (evaluation.ServerSideVerdict || mutator.ServerSideEnforced ? "Guard SPI verdict: eligible" : "eligible")
            : (evaluation.Indeterminate ? "audit incomplete (fails closed): " : string.Empty) + string.Join("; ", evaluation.Blockers);
        return new AccessGate(MediaOnlyGate, evaluation.Eligible, detail);
    }
}
