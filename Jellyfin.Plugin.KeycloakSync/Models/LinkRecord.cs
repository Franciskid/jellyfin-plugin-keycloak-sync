using System;
using System.Collections.Generic;

namespace Jellyfin.Plugin.KeycloakSync.Models;

/// <summary>
/// One link between a Jellyfin user and a Keycloak user. Links are keyed strictly on
/// <c>(JellyfinUserId, KeycloakSub)</c>; usernames and emails are refreshed caches only.
/// Instances handed out by <see cref="Storage.LinkStore"/> snapshots must be treated as read-only.
/// </summary>
public sealed class LinkRecord
{
    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Keycloak user id (<c>sub</c>).</summary>
    public string KeycloakSub { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the monotonic revision, bumped by <see cref="Storage.LinkStore"/> on every write. A
    /// planned action captures it and is refused at apply time when the link changed in between.
    /// </summary>
    public long Revision { get; set; }

    /// <summary>Gets or sets a value indicating whether inbound enforcement is suspended for this account (e.g. after Revert-All).</summary>
    public bool InboundSuspended { get; set; }

    /// <summary>Gets or sets why inbound enforcement is suspended.</summary>
    public string? InboundSuspendedReason { get; set; }

    /// <summary>Gets or sets a value indicating whether a revert to local sign-in started but did not finish (retried by Revert-All).</summary>
    public bool RevertPending { get; set; }

    /// <summary>Gets or sets whether the account was enabled when the pending revert started (so it is re-enabled at the end).</summary>
    public bool? RevertWasEnabled { get; set; }

    /// <summary>Gets or sets when a hard delete was blocked by an incomplete device/token/session teardown (retried next cycle).</summary>
    public DateTime? PendingTeardownSinceUtc { get; set; }

    /// <summary>Gets or sets the last teardown error.</summary>
    public string? PendingTeardownError { get; set; }

    /// <summary>Gets or sets the cached Keycloak username (refreshed by sync, used for ROPC).</summary>
    public string KeycloakUsername { get; set; } = string.Empty;

    /// <summary>Gets or sets the cached Keycloak email.</summary>
    public string? KeycloakEmail { get; set; }

    /// <summary>Gets or sets when the link was created.</summary>
    public DateTime LinkedAtUtc { get; set; }

    /// <summary>Gets or sets a value indicating whether Jellyfin password changes are pushed to Keycloak (per-user opt-in).</summary>
    public bool AllowPasswordSyncToKeycloak { get; set; }

    /// <summary>Gets or sets a value indicating whether deleting the Jellyfin user may delete the Keycloak user (per-user opt-in).</summary>
    public bool AllowKeycloakDelete { get; set; }

    /// <summary>
    /// Gets or sets whether inbound Keycloak status sync (disabling/re-enabling when Keycloak disables
    /// the account or removes the Jellyfin role) is active for this user. Null uses the safe default:
    /// on for non-administrators, off for administrators. Administrators who opt in can only be
    /// disabled or re-enabled (never deleted, and never when they are the last enabled local admin).
    /// </summary>
    public bool? SyncStatusFromKeycloak { get; set; }

    /// <summary>Returns whether inbound status sync from Keycloak is active for this link.</summary>
    /// <param name="isAdministrator">Whether the Jellyfin user is an administrator.</param>
    /// <returns>True when inbound status sync should run for this user.</returns>
    public bool ShouldSyncStatus(bool isAdministrator) => SyncStatusFromKeycloak ?? !isAdministrator;

    /// <summary>Gets or sets a value indicating whether the plugin (not Jellyfin, not an admin) disabled this user.</summary>
    public bool DisabledByPlugin { get; set; }

    /// <summary>Gets or sets why the plugin disabled the user.</summary>
    public string? DisabledReason { get; set; }

    /// <summary>Gets or sets the last time the Keycloak state was refreshed.</summary>
    public DateTime? LastSyncedUtc { get; set; }

    /// <summary>Gets or sets the last seen Keycloak <c>enabled</c> flag.</summary>
    public bool? KeycloakEnabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the Jellyfin role was effective at last sync.</summary>
    public bool? HasJellyfinRole { get; set; }

    /// <summary>Gets or sets a value indicating whether the Seerr role was effective at last sync.</summary>
    public bool? HasSeerrRole { get; set; }

    /// <summary>Gets or sets the last media-only audit outcome (null = never evaluated).</summary>
    public bool? MediaOnly { get; set; }

    /// <summary>Gets or sets the reasons the account is not media-only.</summary>
    public List<string> EligibilityBlockers { get; set; } = new();

    /// <summary>
    /// Gets or sets the end of the single-use window in which the first password of a freshly
    /// provisioned account may be pushed to Keycloak (and a blank password is a no-op).
    /// </summary>
    public DateTime? InitialPasswordDeadlineUtc { get; set; }

    /// <summary>Gets or sets a value indicating whether this plugin created the Keycloak user.</summary>
    public bool CreatedByPlugin { get; set; }

    /// <summary>Gets or sets the Seerr user id, once known.</summary>
    public int? SeerrUserId { get; set; }

    /// <summary>Gets or sets a value indicating whether the plugin revoked the Seerr permissions.</summary>
    public bool SeerrRevokedByPlugin { get; set; }

    /// <summary>Gets or sets when the Keycloak deletion was confirmed.</summary>
    public DateTime? KeycloakDeletedConfirmedUtc { get; set; }

    /// <summary>Gets or sets when the Jellyfin user is due for deletion after the grace period.</summary>
    public DateTime? PendingDeleteAfterUtc { get; set; }

    /// <summary>Gets or sets the authentication provider the user had before linking.</summary>
    public string? PreviousAuthenticationProviderId { get; set; }

    /// <summary>Gets or sets the password reset provider the user had before linking.</summary>
    public string? PreviousPasswordResetProviderId { get; set; }

    /// <summary>
    /// Gets or sets a fingerprint of the random local password the plugin set on its last switch to
    /// local sign-in, so that hash is never offered back as "the user's previous password".
    /// </summary>
    public string? RandomLocalPasswordFingerprint { get; set; }

    /// <summary>Creates a shallow copy whose list is independent.</summary>
    /// <returns>The copy.</returns>
    public LinkRecord Clone()
    {
        var copy = (LinkRecord)MemberwiseClone();
        copy.EligibilityBlockers = new List<string>(EligibilityBlockers);
        return copy;
    }
}

/// <summary>On-disk shape of <c>links.json</c>.</summary>
public sealed class LinkFile
{
    /// <summary>The current schema version.</summary>
    public const int CurrentSchemaVersion = 1;

    /// <summary>Gets or sets the schema version.</summary>
    public int SchemaVersion { get; set; } = CurrentSchemaVersion;

    /// <summary>Gets or sets the links.</summary>
    public List<LinkRecord> Links { get; set; } = new();
}
