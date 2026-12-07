using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Data.Queries;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Devices;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>Outcome of a user mutation.</summary>
public sealed class MutationResult
{
    /// <summary>Gets or sets a value indicating whether it succeeded (or was already in the target state).</summary>
    public bool Success { get; set; }

    /// <summary>Gets or sets a value indicating whether anything changed.</summary>
    public bool Changed { get; set; }

    /// <summary>Gets or sets the message.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the action was refused because the plan it came from is stale.</summary>
    public bool Stale { get; set; }

    /// <summary>Creates a success.</summary>
    /// <param name="message">Message.</param>
    /// <param name="changed">Whether anything changed.</param>
    /// <returns>The result.</returns>
    public static MutationResult Ok(string message, bool changed = true) => new() { Success = true, Changed = changed, Message = message };

    /// <summary>Creates a refusal.</summary>
    /// <param name="message">Message.</param>
    /// <returns>The result.</returns>
    public static MutationResult Refused(string message) => new() { Success = false, Message = message };

    /// <summary>Creates a stale-plan refusal (nothing was changed).</summary>
    /// <param name="message">Message.</param>
    /// <returns>The result.</returns>
    public static MutationResult StalePlan(string message) => new() { Success = false, Stale = true, Message = message };
}

/// <summary>
/// What an inbound action was planned against. Locked mutations re-read the link and the user
/// inside the per-user lock and refuse when either no longer matches.
/// </summary>
/// <param name="KeycloakSub">The Keycloak id the link pointed to at planning time.</param>
/// <param name="LinkRevision">The link revision at planning time.</param>
public sealed record MutationExpectation(string KeycloakSub, long LinkRevision);

/// <summary>Outcome of "Revert All Users to Local Auth".</summary>
public sealed class RevertAllResult
{
    /// <summary>Gets or sets the users switched back.</summary>
    public List<string> Reverted { get; set; } = new();

    /// <summary>Gets or sets failures.</summary>
    public List<string> Failed { get; set; } = new();
}

/// <summary>
/// Every write to Jellyfin users goes through here, under these rules (P0-7, P0-8):
/// <list type="bullet">
/// <item>Lock order: <see cref="PerUserLockRegistry"/> first, then Jellyfin's own user lock (inside <see cref="IUserManager"/>). Never called from provider callbacks.</item>
/// <item>Never round-trip <c>GetUserDto(...).Policy</c> into <c>UpdatePolicyAsync</c> (it drops <c>EnableLyricManagement</c> and skips the controller's guards): always re-read with <c>GetUserById</c>, check <c>!IsAdministrator</c> and the last-enabled-user guard, mutate the entity, then <c>UpdateUserAsync</c>.</item>
/// <item>Disable = <c>IsDisabled</c> + end live sessions; devices are kept so TVs resume without re-pairing.</item>
/// <item>Delete = disable, delete devices, revoke tokens, end sessions (all must succeed, else the delete is retried later), persist the Seerr cleanup intent (no delete without it), suppress the echo, <c>DeleteUserAsync</c>, then Seerr (the persisted intent is cleared only once Seerr confirms; never while the Jellyfin user still exists).</item>
/// <item>Revert to local = invalidate pending local reset PINs (strict), disable (when another enabled user remains), scramble the stored local hash and switch provider in one write, rotate the password through Jellyfin, re-read the user, re-enable — the pre-migration hash is never reachable, not even for the last enabled user.</item>
/// <item>Inbound actions carry a <see cref="MutationExpectation"/> and are revalidated inside the per-user lock.</item>
/// </list>
/// </summary>
public sealed class UserMutationService
{
    /// <summary>Jellyfin's built-in authentication provider id.</summary>
    public const string DefaultAuthenticationProviderId = "Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider";

    /// <summary>Jellyfin's built-in password reset provider id.</summary>
    public const string DefaultPasswordResetProviderId = "Jellyfin.Server.Implementations.Users.DefaultPasswordResetProvider";

    private readonly IUserManager _userManager;
    private readonly ISessionManager _sessionManager;
    private readonly IDeviceManager _deviceManager;
    private readonly LinkStore _links;
    private readonly PerUserLockRegistry _locks;
    private readonly SyncSuppressionRegistry _suppression;
    private readonly AuditLogStore _audit;
    private readonly SeerrSyncClient _seerr;
    private readonly SyncStateStore _state;
    private readonly KeycloakSyncPaths _paths;
    private readonly ILogger<UserMutationService> _logger;
    private readonly SemaphoreSlim _adminBreakGlassLock = new(1, 1);

    /// <summary>Initializes a new instance of the <see cref="UserMutationService"/> class.</summary>
    /// <param name="userManager">User manager.</param>
    /// <param name="sessionManager">Session manager.</param>
    /// <param name="deviceManager">Device manager.</param>
    /// <param name="links">Links.</param>
    /// <param name="locks">Per-user locks.</param>
    /// <param name="suppression">Echo suppression.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="seerr">Seerr client.</param>
    /// <param name="state">Sync state (Seerr cleanup retries).</param>
    /// <param name="paths">Plugin paths (local reset PIN hygiene).</param>
    /// <param name="logger">Logger.</param>
    public UserMutationService(
        IUserManager userManager,
        ISessionManager sessionManager,
        IDeviceManager deviceManager,
        LinkStore links,
        PerUserLockRegistry locks,
        SyncSuppressionRegistry suppression,
        AuditLogStore audit,
        SeerrSyncClient seerr,
        SyncStateStore state,
        KeycloakSyncPaths paths,
        ILogger<UserMutationService> logger)
    {
        _userManager = userManager;
        _sessionManager = sessionManager;
        _deviceManager = deviceManager;
        _links = links;
        _locks = locks;
        _suppression = suppression;
        _audit = audit;
        _seerr = seerr;
        _state = state;
        _paths = paths;
        _logger = logger;
    }

    /// <summary>Generates a strong random password (used whenever a user goes back to local auth).</summary>
    /// <returns>The password.</returns>
    public static string GenerateRandomPassword()
    {
        Span<byte> bytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Whether a user is currently disabled by Jellyfin or an admin rather than by this plugin.</summary>
    /// <param name="user">The user.</param>
    /// <param name="link">Its link, if any.</param>
    /// <returns>Whether "Locked by Jellyfin".</returns>
    public static bool IsLockedByJellyfin(User user, LinkRecord? link)
        => user.HasPermission(PermissionKind.IsDisabled) && link?.DisabledByPlugin != true;

    /// <summary>Disables a user and ends its sessions, keeping its devices.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public Task<MutationResult> DisableAsync(Guid jellyfinUserId, string reason, CancellationToken cancellationToken)
        => DisableAsync(jellyfinUserId, reason, null, cancellationToken);

    /// <summary>Disables a user and ends its sessions, keeping its devices; refuses when the plan is stale.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="expected">What the inbound plan was built on (null for administrator actions).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> DisableAsync(Guid jellyfinUserId, string reason, MutationExpectation? expected, CancellationToken cancellationToken)
    {
        // Hold the break-glass lock before the per-user lock (same order as LinkAsync/SwitchProviderAsync)
        // so concurrent admin disables/links can never eliminate the last enabled local administrator.
        await _adminBreakGlassLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
            {
                var user = _userManager.GetUserById(jellyfinUserId);
                if (RefuseIfStale(jellyfinUserId, user, expected, "Disable", allowAdminIfOptedIn: true) is { } stale)
                {
                    return stale;
                }

                if (user is null)
                {
                    return MutationResult.Refused("Jellyfin user not found.");
                }

                var link = _links.GetByJellyfinUserId(jellyfinUserId);
                if (user.HasPermission(PermissionKind.IsAdministrator))
                {
                    if (link?.SyncStatusFromKeycloak != true)
                    {
                        _audit.Write("sync.refused", "Refused to disable a Jellyfin administrator: " + reason, "warning", user.Id, user.Username);
                        return MutationResult.Refused("Administrators are never disabled automatically unless opted into status sync.");
                    }

                    if (!AnotherEnabledLocalAdminRemains(jellyfinUserId))
                    {
                        _audit.Write("sync.refused", "Refused to disable administrator (no enabled local backup admin remains): " + reason, "critical", user.Id, user.Username);
                        return MutationResult.Refused("At least one enabled local administrator must remain active (break-glass).");
                    }
                }

                if (user.HasPermission(PermissionKind.IsDisabled))
                {
                    return MutationResult.Ok(IsLockedByJellyfin(user, link) ? "Already disabled (locked by Jellyfin)." : "Already disabled.", changed: false);
                }

                if (!AnotherEnabledUserRemains(jellyfinUserId))
                {
                    _audit.Write("sync.refused", "Refused to disable the last enabled user: " + reason, "critical", user.Id, user.Username);
                    return MutationResult.Refused("There must be at least one enabled user.");
                }

                user.SetPermission(PermissionKind.IsDisabled, true);
                await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
                if (link is not null)
                {
                    await _links.UpdateAsync(jellyfinUserId, l => { l.DisabledByPlugin = true; l.DisabledReason = reason; }, cancellationToken).ConfigureAwait(false);
                }

                await EndSessionsAsync(jellyfinUserId).ConfigureAwait(false);
                _audit.Write("user.disabled", reason, "warning", user.Id, user.Username, link?.KeycloakSub);
                return MutationResult.Ok("Disabled.");
            }
        }
        finally
        {
            _adminBreakGlassLock.Release();
        }
    }

    /// <summary>Re-enables a user only if this plugin disabled it.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public Task<MutationResult> EnableAsync(Guid jellyfinUserId, string reason, CancellationToken cancellationToken)
        => EnableAsync(jellyfinUserId, reason, null, cancellationToken);

    /// <summary>Re-enables a user only if this plugin disabled it; refuses when the plan is stale.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="expected">What the inbound plan was built on (null for administrator actions).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> EnableAsync(Guid jellyfinUserId, string reason, MutationExpectation? expected, CancellationToken cancellationToken)
    {
        using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            var user = _userManager.GetUserById(jellyfinUserId);
            if (RefuseIfStale(jellyfinUserId, user, expected, "Enable", allowAdminIfOptedIn: true) is { } stale)
            {
                return stale;
            }

            var link = _links.GetByJellyfinUserId(jellyfinUserId);
            if (user is null || link is null)
            {
                return MutationResult.Refused("User or link not found.");
            }

            if (!user.HasPermission(PermissionKind.IsDisabled))
            {
                if (link.DisabledByPlugin)
                {
                    await _links.UpdateAsync(jellyfinUserId, l => { l.DisabledByPlugin = false; l.DisabledReason = null; }, cancellationToken).ConfigureAwait(false);
                }

                return MutationResult.Ok("Already enabled.", changed: false);
            }

            if (!link.DisabledByPlugin)
            {
                // Manual ban or Jellyfin's own lockout: never overridden by sync.
                return MutationResult.Refused("Locked by Jellyfin or an administrator; not re-enabled automatically.");
            }

            user.SetPermission(PermissionKind.IsDisabled, false);
            await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
            await _links.UpdateAsync(jellyfinUserId, l => { l.DisabledByPlugin = false; l.DisabledReason = null; }, cancellationToken).ConfigureAwait(false);
            _audit.Write("user.enabled", reason, "info", user.Id, user.Username, link.KeycloakSub);
            return MutationResult.Ok("Enabled.");
        }
    }

    /// <summary>
    /// Deletes a user with full teardown. Devices, tokens and sessions must all be torn down first;
    /// otherwise nothing is deleted, the failure is persisted on the link and the delete is retried by
    /// a later cycle.
    /// </summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="deleteSeerrUser">Whether to delete the Seerr user too.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public Task<MutationResult> DeleteAsync(Guid jellyfinUserId, string reason, bool deleteSeerrUser, CancellationToken cancellationToken)
        => DeleteAsync(jellyfinUserId, reason, deleteSeerrUser, null, cancellationToken);

    /// <summary>Deletes a user with full teardown; refuses when the inbound plan is stale.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="deleteSeerrUser">Whether to delete the Seerr user too.</param>
    /// <param name="expected">What the inbound plan was built on (null for administrator actions).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> DeleteAsync(Guid jellyfinUserId, string reason, bool deleteSeerrUser, MutationExpectation? expected, CancellationToken cancellationToken)
    {
        LinkRecord? link;
        string username;
        PendingSeerrCleanup? seerrCleanup = null;
        using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            var user = _userManager.GetUserById(jellyfinUserId);
            if (RefuseIfStale(jellyfinUserId, user, expected, "Delete") is { } stale)
            {
                return stale;
            }

            link = _links.GetByJellyfinUserId(jellyfinUserId);
            if (user is null)
            {
                if (link is not null)
                {
                    await _links.RemoveAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false);
                }

                return MutationResult.Ok("Jellyfin user already gone.", changed: false);
            }

            username = user.Username;
            if (user.HasPermission(PermissionKind.IsAdministrator))
            {
                _audit.Write("sync.refused", "Refused to delete a Jellyfin administrator: " + reason, "critical", user.Id, user.Username);
                return MutationResult.Refused("Administrators are never deleted automatically.");
            }

            if (!user.HasPermission(PermissionKind.IsDisabled))
            {
                if (!AnotherEnabledUserRemains(jellyfinUserId))
                {
                    return MutationResult.Refused("There must be at least one enabled user.");
                }

                user.SetPermission(PermissionKind.IsDisabled, true);
                await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
            }

            var teardownErrors = new List<string>();
            await DeleteDevicesAsync(jellyfinUserId, teardownErrors).ConfigureAwait(false);
            try
            {
                await _sessionManager.RevokeUserTokens(jellyfinUserId, null!).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "KeycloakSync: revoking tokens of {User} failed.", username);
                teardownErrors.Add("tokens: " + ex.Message);
            }

            await EndSessionsCoreAsync(jellyfinUserId, teardownErrors).ConfigureAwait(false);
            if (teardownErrors.Count > 0)
            {
                var error = string.Join("; ", teardownErrors);
                if (link is not null)
                {
                    var now = DateTime.UtcNow;
                    await _links.UpdateAsync(jellyfinUserId, l => { l.PendingTeardownSinceUtc ??= now; l.PendingTeardownError = error; }, cancellationToken).ConfigureAwait(false);
                }

                _audit.Write("user.delete_deferred", "Delete deferred (user stays disabled): teardown incomplete: " + error, "warning", jellyfinUserId, username, link?.KeycloakSub);
                return MutationResult.Refused("Teardown incomplete (" + error + "); the user stays disabled and the delete will be retried.");
            }

            if (deleteSeerrUser && _seerr.IsConfigured)
            {
                // Persist the intent BEFORE the Jellyfin delete: a crash between the two deletes must
                // never lose the Seerr cleanup. It is removed only once Seerr confirms.
                // If the intent cannot be made durable, nothing is deleted (the user stays disabled).
                seerrCleanup = new PendingSeerrCleanup { JellyfinUserId = jellyfinUserId, SeerrUserId = link?.SeerrUserId, Username = username, QueuedUtc = DateTime.UtcNow };
                try
                {
                    await PersistPendingSeerrCleanupAsync(seerrCleanup, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "KeycloakSync: the Seerr cleanup intent of {User} could not be persisted; the delete is not performed.", username);
                    _audit.Write("user.delete_deferred", "Delete deferred (user stays disabled): the Seerr cleanup intent could not be persisted: " + ex.Message, "warning", jellyfinUserId, username, link?.KeycloakSub);
                    return MutationResult.Refused("The Seerr cleanup intent could not be persisted (" + ex.Message + "); the user stays disabled and was not deleted.");
                }
            }

            _suppression.SuppressJellyfinDelete(jellyfinUserId);
            _suppression.SuppressJellyfinDeleteUsername(username);
            await _userManager.DeleteUserAsync(jellyfinUserId).ConfigureAwait(false);
            if (link is not null)
            {
                await _links.RemoveAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false);
            }
        }

        _audit.Write("user.deleted", reason, "critical", jellyfinUserId, username, link?.KeycloakSub);

        if (seerrCleanup is not null)
        {
            await DeleteSeerrOrQueueAsync(seerrCleanup, link?.KeycloakSub, cancellationToken).ConfigureAwait(false);
        }

        return MutationResult.Ok("Deleted.");
    }

    /// <summary>Gets the Seerr cleanups still pending (persisted before the Jellyfin delete, or failed earlier).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The pending cleanups (empty when Seerr sync is off or the state is unreadable).</returns>
    public async Task<IReadOnlyList<PendingSeerrCleanup>> GetPendingSeerrCleanupsAsync(CancellationToken cancellationToken)
    {
        if (!_seerr.IsConfigured || _state.LoadError is not null)
        {
            return Array.Empty<PendingSeerrCleanup>();
        }

        return (await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).PendingSeerrCleanups.ToList();
    }

    /// <summary>
    /// Retries pending Seerr cleanups. Callers must only call this outside Shadow Mode and with the
    /// circuit breaker clear (the pending deletions are planned, previewed and counted like any other
    /// destructive action by <see cref="InboundSyncService"/>).
    /// </summary>
    /// <param name="only">Restrict to these Jellyfin user ids (approved halted items), or null for all.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The cleanups that completed.</returns>
    public async Task<IReadOnlyList<PendingSeerrCleanup>> RetryPendingSeerrCleanupsAsync(IReadOnlyCollection<Guid>? only, CancellationToken cancellationToken)
    {
        var completed = new List<PendingSeerrCleanup>();
        var config = Plugin.Config;
        if (config.ShadowMode)
        {
            // Defence in depth: never delete anything in Seerr while Shadow Mode is on.
            return completed;
        }

        foreach (var item in await GetPendingSeerrCleanupsAsync(cancellationToken).ConfigureAwait(false))
        {
            if (only is not null && !only.Contains(item.JellyfinUserId))
            {
                continue;
            }

            if (await DeleteSeerrOrQueueAsync(item, null, cancellationToken).ConfigureAwait(false))
            {
                completed.Add(item);
            }
        }

        return completed;
    }

    /// <summary>
    /// Deletes the Seerr user of a linked Jellyfin user (inbound <c>SeerrDelete</c>). The link and the
    /// user are re-read inside the per-user lock and the plan's expectation is revalidated before Seerr
    /// is called; a relink, revert, suspension, provider change or admin promotion refuses the delete.
    /// </summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="reason">Why.</param>
    /// <param name="expected">What the inbound plan was built on.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome (<see cref="MutationResult.Changed"/> when a Seerr user was deleted).</returns>
    public async Task<MutationResult> DeleteSeerrUserAsync(Guid jellyfinUserId, string reason, MutationExpectation expected, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(expected);
        using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            var user = _userManager.GetUserById(jellyfinUserId);
            if (RefuseIfStale(jellyfinUserId, user, expected, "Seerr delete") is { } stale)
            {
                return stale;
            }

            var link = _links.GetByJellyfinUserId(jellyfinUserId);
            if (user is null || link is null)
            {
                return MutationResult.Refused("User or link not found.");
            }

            if (!_seerr.IsConfigured)
            {
                return MutationResult.Refused("Seerr sync is off.");
            }

            var seerrUser = await _seerr.FindByJellyfinIdAsync(jellyfinUserId, link.SeerrUserId, cancellationToken).ConfigureAwait(false);
            if (seerrUser is null)
            {
                return MutationResult.Ok("No Seerr user to delete.", changed: false);
            }

            await _seerr.DeleteAsync(seerrUser.Id, jellyfinUserId, cancellationToken).ConfigureAwait(false);
            await _links.UpdateAsync(jellyfinUserId, l => { l.SeerrUserId = null; l.SeerrRevokedByPlugin = false; }, cancellationToken).ConfigureAwait(false);
            _audit.Write("seerr.deleted", $"Seerr user {seerrUser.Id} deleted (requests cascade): {reason}", "warning", jellyfinUserId, user.Username, link.KeycloakSub);
            return MutationResult.Ok("Seerr user deleted.");
        }
    }

    /// <summary>
    /// Creates a local Jellyfin user that cannot sign in yet: created, then in ONE write disabled and
    /// given an unusable local hash (Jellyfin creates users password-less), then given a random local
    /// password through Jellyfin while still on the default provider and disabled. The fresh entity is
    /// re-read so no caller ever writes the pre-rotation hash back. The caller sets providers (by
    /// linking) and then calls <see cref="ActivateNewUserAsync"/>.
    /// </summary>
    /// <param name="username">The username.</param>
    /// <returns>The user, re-read after the password rotation.</returns>
    public async Task<User> CreateLockedUserAsync(string username)
    {
        var created = await _userManager.CreateUserAsync(username).ConfigureAwait(false);
        created.SetPermission(PermissionKind.IsDisabled, true);
        created.Password = CreateUnusableLocalHash();
        await _userManager.UpdateUserAsync(created).ConfigureAwait(false);
        await _userManager.ChangePassword(created.Id, GenerateRandomPassword()).ConfigureAwait(false);
        return _userManager.GetUserById(created.Id) ?? throw new InvalidOperationException("The new Jellyfin user disappeared right after creation.");
    }

    /// <summary>Enables a user created by <see cref="CreateLockedUserAsync"/> once its providers are set.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> ActivateNewUserAsync(Guid jellyfinUserId, CancellationToken cancellationToken)
    {
        using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            var user = _userManager.GetUserById(jellyfinUserId);
            if (user is null)
            {
                return MutationResult.Refused("Jellyfin user not found.");
            }

            if (!IsOurs(user) || _links.GetByJellyfinUserId(jellyfinUserId) is null)
            {
                return MutationResult.Refused("The new user is not linked to Keycloak; it stays disabled.");
            }

            if (user.HasPermission(PermissionKind.IsDisabled))
            {
                user.SetPermission(PermissionKind.IsDisabled, false);
                await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
            }

            return MutationResult.Ok("Enabled.");
        }
    }

    /// <summary>Links a Jellyfin user to a Keycloak user and switches it to Keycloak sign-in.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user.</param>
    /// <param name="keycloakUser">The Keycloak user.</param>
    /// <param name="createdByPlugin">Whether the plugin just created the Keycloak user.</param>
    /// <param name="initialPasswordDeadlineUtc">The end of an initial-password window to open, if any.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> LinkAsync(Guid jellyfinUserId, KeycloakUser keycloakUser, bool createdByPlugin, DateTime? initialPasswordDeadlineUtc, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keycloakUser);
        await _adminBreakGlassLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
            {
                var user = _userManager.GetUserById(jellyfinUserId);
                if (user is null)
                {
                    return MutationResult.Refused("Jellyfin user not found.");
                }

                var isAdmin = user.HasPermission(PermissionKind.IsAdministrator);
                if (isAdmin && !AnotherEnabledLocalAdminRemains(jellyfinUserId))
                {
                    return MutationResult.Refused("At least one enabled administrator must stay on local sign-in (break-glass). Create or enable another local administrator first.");
                }

                if (_links.GetByJellyfinUserId(jellyfinUserId) is not null)
                {
                    return MutationResult.Refused("This Jellyfin user is already linked.");
                }

                if (_links.GetBySub(keycloakUser.Id) is not null)
                {
                    return MutationResult.Refused("This Keycloak user is already linked to another Jellyfin user.");
                }

                if (!string.IsNullOrEmpty(keycloakUser.ServiceAccountClientId))
                {
                    return MutationResult.Refused("Service accounts cannot be linked.");
                }

                // Pending local reset PINs are invalidated BEFORE the switch; any failure aborts the link.
                if (InvalidateLocalResetPinsStrict(user) is { } pinError)
                {
                    return pinError;
                }

                var link = new LinkRecord
                {
                    JellyfinUserId = jellyfinUserId,
                    KeycloakSub = keycloakUser.Id,
                    KeycloakUsername = keycloakUser.Username,
                    KeycloakEmail = keycloakUser.Email,
                    KeycloakEnabled = keycloakUser.Enabled,
                    LinkedAtUtc = DateTime.UtcNow,
                    CreatedByPlugin = createdByPlugin,
                    InitialPasswordDeadlineUtc = initialPasswordDeadlineUtc,
                    PreviousAuthenticationProviderId = user.AuthenticationProviderId,
                    PreviousPasswordResetProviderId = user.PasswordResetProviderId
                };

                await _links.AddAsync(link, cancellationToken).ConfigureAwait(false);
                // The user's own local password hash is kept: while the account is on the Keycloak
                // provider, Jellyfin never checks it (and a missing plugin falls back to Jellyfin's
                // invalid provider, not the default one). Keeping it lets "Use local" give the user
                // back the exact password they had, in Jellyfin and in every app that signs in
                // through Jellyfin, such as Seerr.
                var previousAuthProvider = user.AuthenticationProviderId;
                var previousResetProvider = user.PasswordResetProviderId;
                user.AuthenticationProviderId = KeycloakAuthenticationProvider.ProviderId;
                user.PasswordResetProviderId = KeycloakPasswordResetProvider.ProviderId;
                try
                {
                    await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
                }
                catch
                {
                    // The switch did not persist: never leave a link behind for a user still on local
                    // sign-in (a caller may roll back the Keycloak account next, and inbound sync would
                    // then see a dangling link to a deleted account).
                    user.AuthenticationProviderId = previousAuthProvider;
                    user.PasswordResetProviderId = previousResetProvider;
                    await _links.RemoveAsync(jellyfinUserId, CancellationToken.None).ConfigureAwait(false);
                    throw;
                }
                var keepsLocal = HasRestorableLocalPassword(user, link);
                var message = isAdmin
                    ? $"Linked administrator to Keycloak user {keycloakUser.Username} for sign-in (auto-disable, auto-delete and outbound Keycloak writes stay blocked)."
                    : $"Linked to Keycloak user {keycloakUser.Username}; sign-in now goes through Keycloak.";
                _audit.Write("user.linked", message, "info", user.Id, user.Username, keycloakUser.Id);
                var undo = keepsLocal ? " Use local gives them back their current Jellyfin password." : string.Empty;
                return MutationResult.Ok(isAdmin
                    ? "Linked administrator to Keycloak sign-in: they now sign in to Jellyfin and Seerr with their Keycloak password. Auto-disable, auto-delete and outbound Keycloak writes stay blocked." + undo
                    : "Linked: this user now signs in to Jellyfin and Seerr with their Keycloak password." + undo);
            }
        }
        finally
        {
            _adminBreakGlassLock.Release();
        }
    }

    /// <summary>Unlinks a user; by default switches it back to local sign-in with a fresh random password.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public Task<MutationResult> UnlinkAsync(Guid jellyfinUserId, CancellationToken cancellationToken)
        => UnlinkAsync(jellyfinUserId, restorePreviousPassword: false, cancellationToken);

    /// <summary>Unlinks a user and switches it back to local sign-in.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="restorePreviousPassword">
    /// When true and the user still has their own Jellyfin password from before linking, that password
    /// works again; otherwise the user gets a fresh random password.
    /// </param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> UnlinkAsync(Guid jellyfinUserId, bool restorePreviousPassword, CancellationToken cancellationToken)
    {
        using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            var user = _userManager.GetUserById(jellyfinUserId);
            var restored = false;
            if (user is not null && (IsOurs(user) || _links.GetByJellyfinUserId(jellyfinUserId)?.RevertPending == true))
            {
                var outcome = await SwitchToLocalUnlockedAsync(user, null, restorePreviousPassword, cancellationToken).ConfigureAwait(false);
                if (outcome.Refused is { } refused)
                {
                    return refused;
                }

                restored = outcome.Restored;
            }

            var removed = await _links.RemoveAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false);
            if (restored)
            {
                _audit.Write("user.unlinked", "Unlinked; local sign-in restored with the user's own Jellyfin password from before linking.", "warning", jellyfinUserId, user?.Username, removed?.KeycloakSub);
                return MutationResult.Ok("Unlinked. They sign in to Jellyfin and Seerr with the Jellyfin password they had before linking.");
            }

            _audit.Write("user.unlinked", "Unlinked; local sign-in restored with a new random password (set one in Dashboard > Users).", "warning", jellyfinUserId, user?.Username, removed?.KeycloakSub);
            return MutationResult.Ok("Unlinked. Set a new local password for this user in Dashboard > Users.");
        }
    }

    /// <summary>Switches a linked user between Keycloak and local sign-in.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="toKeycloak">Target.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public Task<MutationResult> SwitchProviderAsync(Guid jellyfinUserId, bool toKeycloak, CancellationToken cancellationToken)
        => SwitchProviderAsync(jellyfinUserId, toKeycloak, restorePreviousPassword: false, cancellationToken);

    /// <summary>Switches a linked user between Keycloak and local sign-in.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="toKeycloak">Target.</param>
    /// <param name="restorePreviousPassword">
    /// For a switch to local sign-in: when true and the user still has their own Jellyfin password from
    /// before linking, that password works again; otherwise the user gets a fresh random password.
    /// </param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> SwitchProviderAsync(Guid jellyfinUserId, bool toKeycloak, bool restorePreviousPassword, CancellationToken cancellationToken)
    {
        if (toKeycloak)
        {
            await _adminBreakGlassLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        try
        {
            using (await _locks.AcquireAsync(jellyfinUserId, cancellationToken).ConfigureAwait(false))
            {
                var user = _userManager.GetUserById(jellyfinUserId);
                if (user is null)
                {
                    return MutationResult.Refused("Jellyfin user not found.");
                }

                if (toKeycloak)
                {
                    if (user.HasPermission(PermissionKind.IsAdministrator) && !AnotherEnabledLocalAdminRemains(jellyfinUserId))
                    {
                        return MutationResult.Refused("At least one enabled administrator must stay on local sign-in (break-glass). Create or enable another local administrator first.");
                    }

                    if (_links.GetByJellyfinUserId(jellyfinUserId) is null)
                    {
                        return MutationResult.Refused("Link the user to a Keycloak account first.");
                    }

                    if (IsOurs(user) && string.Equals(user.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal) && _links.GetByJellyfinUserId(jellyfinUserId)?.InboundSuspended != true)
                    {
                        return MutationResult.Ok("Already on Keycloak sign-in.", changed: false);
                    }

                    if (InvalidateLocalResetPinsStrict(user) is { } pinError)
                    {
                        return pinError;
                    }

                    // The local hash is kept (never checked while on Keycloak) so "Use local" can give it back.
                    user.AuthenticationProviderId = KeycloakAuthenticationProvider.ProviderId;
                    user.PasswordResetProviderId = KeycloakPasswordResetProvider.ProviderId;
                    await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
                    await _links.ReviseAsync(jellyfinUserId, l => { l.InboundSuspended = false; l.InboundSuspendedReason = null; l.RevertPending = false; l.RevertWasEnabled = null; }, cancellationToken).ConfigureAwait(false);
                    _audit.Write("user.provider", "Switched to Keycloak sign-in.", "info", user.Id, user.Username);
                    return MutationResult.Ok("Switched to Keycloak.");
                }

                if (!IsOurs(user) && _links.GetByJellyfinUserId(jellyfinUserId)?.RevertPending != true)
                {
                    return MutationResult.Ok("Already on local sign-in.", changed: false);
                }

                var outcome = await SwitchToLocalUnlockedAsync(user, "switched to local sign-in", restorePreviousPassword, cancellationToken).ConfigureAwait(false);
                if (outcome.Refused is { } refused)
                {
                    return refused;
                }

                if (outcome.Restored)
                {
                    _audit.Write("user.provider", "Switched to local sign-in with the user's own Jellyfin password from before linking.", "warning", user.Id, user.Username);
                    return MutationResult.Ok("Switched to local sign-in. They sign in to Jellyfin and Seerr with the Jellyfin password they had before linking.");
                }

                _audit.Write("user.provider", "Switched to local sign-in with a new random password.", "warning", user.Id, user.Username);
                return MutationResult.Ok("Switched to local sign-in. Set a new password in Dashboard > Users.");
            }
        }
        finally
        {
            if (toKeycloak)
            {
                _adminBreakGlassLock.Release();
            }
        }
    }

    /// <summary>
    /// The escape hatch: every user on the Keycloak provider (or linked) goes back to
    /// <c>DefaultAuthenticationProvider</c> + <c>DefaultPasswordResetProvider</c> with a fresh random
    /// password, so a stale pre-migration hash can never silently work again. Links are kept so the
    /// switch can be reversed per user, but inbound enforcement is suspended on every reverted account.
    /// Users whose earlier revert did not finish, or whose link is not yet suspended, are processed too.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<RevertAllResult> RevertAllToLocalAsync(CancellationToken cancellationToken)
    {
        const string SuspendReason = "Revert-All to local sign-in";
        var result = new RevertAllResult();
        var linkedIds = new HashSet<Guid>(_links.All.Select(l => l.JellyfinUserId));
        var candidates = _userManager.GetUsers().Where(u => IsOurs(u) || linkedIds.Contains(u.Id)).Select(u => u.Id).ToList();
        foreach (var id in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using (await _locks.AcquireAsync(id, cancellationToken).ConfigureAwait(false))
                {
                    var user = _userManager.GetUserById(id);
                    if (user is null)
                    {
                        continue;
                    }

                    var link = _links.GetByJellyfinUserId(id);
                    if (IsOurs(user) || link?.RevertPending == true)
                    {
                        if (await RevertUserUnlockedAsync(user, SuspendReason, cancellationToken).ConfigureAwait(false) is { } refused)
                        {
                            result.Failed.Add(user.Username + ": " + refused.Message);
                            continue;
                        }

                        result.Reverted.Add(user.Username);
                    }
                    else if (link is not null && !link.InboundSuspended)
                    {
                        // Already on local sign-in but still enforced: suspend so sync cannot touch it.
                        await _links.ReviseAsync(id, l => { l.InboundSuspended = true; l.InboundSuspendedReason = SuspendReason; }, cancellationToken).ConfigureAwait(false);
                        result.Reverted.Add(user.Username + " (enforcement suspended)");
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "KeycloakSync: could not revert user {Id} to local auth.", id);
                result.Failed.Add(id.ToString("N") + ": " + ex.Message);
            }
        }

        _audit.Write("revert.all", $"Reverted {result.Reverted.Count} users to local sign-in (random passwords, inbound enforcement suspended); {result.Failed.Count} failures.", "critical");
        return result;
    }

    /// <summary>Ends every live session of a user (devices and tokens are kept).</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <returns>A task.</returns>
    public Task EndSessionsAsync(Guid jellyfinUserId) => EndSessionsCoreAsync(jellyfinUserId, null);

    /// <summary>
    /// Deletes Jellyfin's pending local password-reset PIN files (<c>passwordreset*.json</c>) for a
    /// username, so a PIN issued before a link or provider switch can never be redeemed afterwards.
    /// </summary>
    /// <param name="programDataPath">Jellyfin's program data folder.</param>
    /// <param name="username">The username.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="failures">Collects files that could not be inspected or removed (a strict caller refuses to proceed).</param>
    /// <returns>The number of PIN files removed.</returns>
    internal static int InvalidateLocalResetPins(string? programDataPath, string username, ILogger logger, List<string>? failures = null)
    {
        if (string.IsNullOrEmpty(programDataPath) || string.IsNullOrEmpty(username) || !Directory.Exists(programDataPath))
        {
            return 0;
        }

        var removed = 0;
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(programDataPath, "passwordreset*.json").ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "KeycloakSync: could not list reset PIN files in {Path}.", programDataPath);
            failures?.Add(programDataPath + ": " + ex.Message);
            return 0;
        }

        foreach (var file in files)
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllBytes(file));
                var match = doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.EnumerateObject().Any(p => string.Equals(p.Name, "UserName", StringComparison.OrdinalIgnoreCase)
                        && p.Value.ValueKind == JsonValueKind.String
                        && string.Equals(p.Value.GetString(), username, StringComparison.OrdinalIgnoreCase));
                if (match)
                {
                    File.Delete(file);
                    removed++;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                logger.LogWarning(ex, "KeycloakSync: could not inspect or remove reset PIN file {File}.", file);
                failures?.Add(Path.GetFileName(file) + ": " + ex.Message);
            }
        }

        return removed;
    }

    /// <summary>Counts orphan devices of a (deleted) user. Used by the smoke test.</summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <returns>The number of device rows left.</returns>
    public int CountDevices(Guid jellyfinUserId) => _deviceManager.GetDevices(new DeviceQuery { UserId = jellyfinUserId }).Items.Count;

    /// <summary>Whether at least one other enabled Jellyfin administrator stays on local sign-in (break-glass).</summary>
    /// <param name="exceptUserId">The administrator being linked or switched to Keycloak.</param>
    /// <returns>True when another enabled local administrator remains.</returns>
    public bool AnotherEnabledLocalAdminRemains(Guid exceptUserId)
        => _userManager.GetUsers().Any(u =>
            !u.Id.Equals(exceptUserId)
            && u.HasPermission(PermissionKind.IsAdministrator)
            && !u.HasPermission(PermissionKind.IsDisabled)
            && !IsOurs(u));

    /// <summary>
    /// Builds a stored local password hash nobody can match: Jellyfin's PHC format
    /// (<c>$PBKDF2-SHA512$iterations=…$salt$hash</c>) with a random salt and a random digest, i.e. a
    /// digest with no known preimage. Written straight onto the entity so the previous local hash is
    /// replaced before the account ever reaches <c>DefaultAuthenticationProvider</c>.
    /// </summary>
    /// <returns>The hash string.</returns>
    /// <summary>
    /// Whether the stored local hash is the user's own Jellyfin password from before linking: a real
    /// Jellyfin PBKDF2 hash, not one of the plugin's unusable or random ones, on a user that was on
    /// Jellyfin's default sign-in before the link.
    /// </summary>
    /// <param name="user">The user.</param>
    /// <param name="link">The user's link, if any.</param>
    /// <returns>True when switching back to local sign-in can keep that password.</returns>
    internal static bool HasRestorableLocalPassword(User user, LinkRecord? link)
    {
        if (link is null || link.RevertPending || !JellyfinPasswordHashParser.CanMigrate(user.Password) || IsUnusableLocalHash(user.Password))
        {
            return false;
        }

        if (link.PreviousAuthenticationProviderId is { Length: > 0 } previous
            && !previous.EndsWith(".DefaultAuthenticationProvider", StringComparison.Ordinal))
        {
            return false;
        }

        return !string.Equals(link.RandomLocalPasswordFingerprint, Fingerprint(user.Password), StringComparison.Ordinal);
    }

    /// <summary>Whether a stored hash is one the plugin generated to be unusable (64-byte salt and key).</summary>
    /// <param name="hash">The stored hash.</param>
    /// <returns>True for the plugin's own unusable hashes.</returns>
    internal static bool IsUnusableLocalHash(string? hash)
    {
        // Jellyfin salts are 16 bytes; only CreateUnusableLocalHash writes a 64-byte salt.
        var parts = hash?.Split('$');
        return parts is { Length: 5 } && parts[1] == "PBKDF2-SHA512" && parts[3].Length == 128 && parts[4].Length == 128;
    }

    private static string? Fingerprint(string? hash)
        => string.IsNullOrEmpty(hash) ? null : Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(hash)));

    internal static string CreateUnusableLocalHash()
        => "$PBKDF2-SHA512$iterations=210000$" + Convert.ToHexString(RandomNumberGenerator.GetBytes(64)) + "$" + Convert.ToHexString(RandomNumberGenerator.GetBytes(64));

    /// <summary>
    /// Revalidates an inbound action inside the per-user lock. Returns null when it may proceed, else a
    /// stale refusal (also written to the audit log). Administrator actions (no expectation) always proceed.
    /// </summary>
    /// <param name="jellyfinUserId">The user.</param>
    /// <param name="user">The fresh user (read inside the lock).</param>
    /// <param name="expected">The plan's expectation.</param>
    /// <param name="what">The action (for the audit log).</param>
    /// <param name="allowAdminIfOptedIn">When true, allows the action on an administrator who explicitly opted in via <see cref="LinkRecord.SyncStatusFromKeycloak"/>.</param>
    /// <returns>Null or the refusal.</returns>
    private MutationResult? RefuseIfStale(Guid jellyfinUserId, User? user, MutationExpectation? expected, string what, bool allowAdminIfOptedIn = false)
    {
        if (expected is null)
        {
            return null;
        }

        var link = _links.GetByJellyfinUserId(jellyfinUserId);
        string? why = null;
        if (link is null)
        {
            why = "the link was removed";
        }
        else if (!string.Equals(link.KeycloakSub, expected.KeycloakSub, StringComparison.Ordinal))
        {
            why = "the link now points to another Keycloak user";
        }
        else if (link.Revision != expected.LinkRevision)
        {
            why = $"the link changed since planning (revision {expected.LinkRevision} -> {link.Revision})";
        }
        else if (link.InboundSuspended)
        {
            why = "inbound enforcement is suspended for this account";
        }
        else if (link.RevertPending)
        {
            why = "a revert to local sign-in is in progress";
        }
        else if (user is null)
        {
            why = "the Jellyfin user no longer exists";
        }
        else if (user.HasPermission(PermissionKind.IsAdministrator) && (!allowAdminIfOptedIn || link.SyncStatusFromKeycloak != true))
        {
            why = "the Jellyfin user is an administrator";
        }
        else if (!link.ShouldSyncStatus(user.HasPermission(PermissionKind.IsAdministrator)))
        {
            why = "automatic status sync is off for this account";
        }
        else if (!string.Equals(user.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal))
        {
            why = "the Jellyfin user is no longer on Keycloak sign-in";
        }

        if (why is null)
        {
            return null;
        }

        _audit.Write("sync.stale_plan", $"{what} not applied (revalidated under the user lock): {why}.", "warning", jellyfinUserId, user?.Username, expected.KeycloakSub);
        return MutationResult.StalePlan($"Stale plan: {why}.");
    }

    private static bool IsOurs(User user)
        => string.Equals(user.AuthenticationProviderId, KeycloakAuthenticationProvider.ProviderId, StringComparison.Ordinal)
           || string.Equals(user.PasswordResetProviderId, KeycloakPasswordResetProvider.ProviderId, StringComparison.Ordinal);

    private bool AnotherEnabledUserRemains(Guid exceptUserId)
        => _userManager.GetUsers().Any(u => !u.Id.Equals(exceptUserId) && !u.HasPermission(PermissionKind.IsDisabled));

    // Atomic revert: strict PIN cleanup -> disable (when possible) -> scramble the stored hash + switch
    // provider in ONE write -> rotate the password through Jellyfin -> re-read -> re-enable. A crash in
    // between leaves the account disabled (or with an unusable hash) and RevertPending set; Revert-All /
    // Unlink finish it. Returns null on success, or the refusal when a PIN file could not be cleared
    // (nothing has been written then).
    // Back to local sign-in. With restorePreviousPassword and a restorable hash, only the provider ids
    // change, in one write, so the user's own Jellyfin password works again; otherwise the random-password
    // revert below runs. Restored is true only when the user's own password was kept.
    private async Task<(MutationResult? Refused, bool Restored)> SwitchToLocalUnlockedAsync(User user, string? suspendReason, bool restorePreviousPassword, CancellationToken cancellationToken)
    {
        var link = _links.GetByJellyfinUserId(user.Id);
        if (!restorePreviousPassword || !HasRestorableLocalPassword(user, link))
        {
            return (await RevertUserUnlockedAsync(user, suspendReason, cancellationToken).ConfigureAwait(false), false);
        }

        if (InvalidateLocalResetPinsStrict(user) is { } pinError)
        {
            return (pinError, false);
        }

        if (suspendReason is not null)
        {
            await _links.ReviseAsync(user.Id, l => { l.InboundSuspended = true; l.InboundSuspendedReason = suspendReason; }, cancellationToken).ConfigureAwait(false);
        }

        var (authId, resetId) = ResolveDefaultProviderIds();
        user.AuthenticationProviderId = authId;
        user.PasswordResetProviderId = resetId;
        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
        return (null, true);
    }

    private async Task<MutationResult?> RevertUserUnlockedAsync(User user, string? suspendReason, CancellationToken cancellationToken)
    {
        // Pending local reset PINs must be gone BEFORE the account reaches the default reset provider,
        // or a PIN issued earlier could be redeemed afterwards; any failure aborts the revert.
        if (InvalidateLocalResetPinsStrict(user) is { } pinError)
        {
            return pinError;
        }

        var userId = user.Id;
        var link = _links.GetByJellyfinUserId(userId);
        var isDisabled = user.HasPermission(PermissionKind.IsDisabled);
        var reenable = link?.RevertPending == true && link.RevertWasEnabled is bool prior ? prior : !isDisabled;
        if (link is not null)
        {
            await _links.ReviseAsync(
                userId,
                l =>
                {
                    l.RevertPending = true;
                    l.RevertWasEnabled = reenable;
                    if (suspendReason is not null)
                    {
                        l.InboundSuspended = true;
                        l.InboundSuspendedReason = suspendReason;
                    }
                },
                cancellationToken).ConfigureAwait(false);
        }

        if (!isDisabled && AnotherEnabledUserRemains(userId))
        {
            user.SetPermission(PermissionKind.IsDisabled, true);
            await _userManager.UpdateUserAsync(user).ConfigureAwait(false);
        }

        // The pre-migration local hash is replaced in the SAME write that moves the account to the
        // default provider, so it is never reachable — not even for the last enabled user, which cannot
        // be disabled first.
        var (authId, resetId) = ResolveDefaultProviderIds();
        user.Password = CreateUnusableLocalHash();
        user.AuthenticationProviderId = authId;
        user.PasswordResetProviderId = resetId;
        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);

        // Now on the default provider, so this hashes a new local password (never reaches Keycloak).
        await _userManager.ChangePassword(userId, GenerateRandomPassword()).ConfigureAwait(false);
        InvalidateLocalResetPins(user.Username);

        // ChangePassword persisted a new hash on Jellyfin's own copy: never write our pre-rotation
        // entity back over it. Re-read before re-enabling.
        var fresh = _userManager.GetUserById(userId)
            ?? throw new InvalidOperationException("The Jellyfin user disappeared during the revert; it stays reverted but disabled.");
        if (reenable && fresh.HasPermission(PermissionKind.IsDisabled))
        {
            fresh.SetPermission(PermissionKind.IsDisabled, false);
            await _userManager.UpdateUserAsync(fresh).ConfigureAwait(false);
        }

        if (link is not null)
        {
            var randomFingerprint = Fingerprint(fresh.Password);
            await _links.ReviseAsync(userId, l => { l.RevertPending = false; l.RevertWasEnabled = null; l.RandomLocalPasswordFingerprint = randomFingerprint; }, cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private void InvalidateLocalResetPins(string username)
    {
        var removed = InvalidateLocalResetPins(_paths.ProgramDataPath, username, _logger);
        if (removed > 0)
        {
            _audit.Write("user.reset_pins_invalidated", $"Invalidated {removed} pending local password-reset PIN(s).", "info", null, username);
        }
    }

    // Before any provider switch (to Keycloak, or back to local): every pending local PIN must be gone, or nothing switches.
    private MutationResult? InvalidateLocalResetPinsStrict(User user)
    {
        var failures = new List<string>();
        var removed = InvalidateLocalResetPins(_paths.ProgramDataPath, user.Username, _logger, failures);
        if (removed > 0)
        {
            _audit.Write("user.reset_pins_invalidated", $"Invalidated {removed} pending local password-reset PIN(s).", "info", user.Id, user.Username);
        }

        if (failures.Count == 0)
        {
            return null;
        }

        var error = string.Join("; ", failures);
        _audit.Write("user.reset_pins_failed", "Pending local password-reset PINs could not be invalidated; the provider was not switched: " + error, "warning", user.Id, user.Username);
        return MutationResult.Refused("Pending local password-reset PINs could not be invalidated (" + error + "); the sign-in provider was not switched.");
    }

    // Throws when the intent cannot be made durable; the caller must then not delete the Jellyfin user.
    private async Task PersistPendingSeerrCleanupAsync(PendingSeerrCleanup item, CancellationToken cancellationToken)
    {
        if (_state.LoadError is { } loadError)
        {
            throw new InvalidOperationException("sync-state.json is unreadable (" + loadError + ")");
        }

        await _state.UpdateAsync(
            s =>
            {
                if (!s.PendingSeerrCleanups.Any(p => p.JellyfinUserId == item.JellyfinUserId))
                {
                    s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = item.JellyfinUserId, SeerrUserId = item.SeerrUserId, Username = item.Username, QueuedUtc = item.QueuedUtc });
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task EndSessionsCoreAsync(Guid jellyfinUserId, List<string>? errors)
    {
        var sessionIds = _sessionManager.Sessions.Where(s => s.UserId.Equals(jellyfinUserId)).Select(s => s.Id).ToList();
        foreach (var sessionId in sessionIds)
        {
            try
            {
                await _sessionManager.ReportSessionEnded(sessionId).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "KeycloakSync: could not end session {Session}.", sessionId);
                errors?.Add("session " + sessionId + ": " + ex.Message);
            }
        }
    }

    private async Task<bool> DeleteSeerrOrQueueAsync(PendingSeerrCleanup item, string? sub, CancellationToken cancellationToken)
    {
        using (await _locks.AcquireAsync(item.JellyfinUserId, cancellationToken).ConfigureAwait(false))
        {
            if (_userManager.GetUserById(item.JellyfinUserId) is { } stillThere)
            {
                // The Jellyfin delete never happened (failed or crashed before running): the intent is
                // stale. Never delete the Seerr account of a live user; a later delete re-queues it.
                if (_state.LoadError is null)
                {
                    await _state.UpdateAsync(s => s.PendingSeerrCleanups.RemoveAll(p => p.JellyfinUserId == item.JellyfinUserId), cancellationToken).ConfigureAwait(false);
                }

                _audit.Write("seerr.cleanup_refused", "Pending Seerr cleanup dropped without deleting anything: the Jellyfin user still exists.", "warning", item.JellyfinUserId, stillThere.Username, sub);
                return false;
            }

            return await DeleteSeerrOrQueueLockedAsync(item, sub, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<bool> DeleteSeerrOrQueueLockedAsync(PendingSeerrCleanup item, string? sub, CancellationToken cancellationToken)
    {
        try
        {
            var seerrUser = await _seerr.FindByJellyfinIdAsync(item.JellyfinUserId, item.SeerrUserId, cancellationToken).ConfigureAwait(false);
            if (seerrUser is not null)
            {
                await _seerr.DeleteAsync(seerrUser.Id, item.JellyfinUserId, cancellationToken).ConfigureAwait(false);
                _audit.Write("seerr.deleted", "Deleted Seerr user " + seerrUser.Id + " (its requests cascade).", "warning", item.JellyfinUserId, item.Username, sub);
            }

            if (_state.LoadError is null)
            {
                await _state.UpdateAsync(s => s.PendingSeerrCleanups.RemoveAll(p => p.JellyfinUserId == item.JellyfinUserId), cancellationToken).ConfigureAwait(false);
            }

            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _audit.Write("seerr.error", "Seerr delete failed (queued for retry): " + ex.Message, "warning", item.JellyfinUserId, item.Username, sub);
            if (_state.LoadError is null)
            {
                await _state.UpdateAsync(
                    s =>
                    {
                        var existing = s.PendingSeerrCleanups.FirstOrDefault(p => p.JellyfinUserId == item.JellyfinUserId);
                        if (existing is null)
                        {
                            existing = new PendingSeerrCleanup { JellyfinUserId = item.JellyfinUserId, SeerrUserId = item.SeerrUserId, Username = item.Username, QueuedUtc = item.QueuedUtc };
                            s.PendingSeerrCleanups.Add(existing);
                        }

                        existing.Attempts++;
                        existing.LastError = ex.Message;
                    },
                    CancellationToken.None).ConfigureAwait(false);
            }

            return false;
        }
    }

    private (string AuthId, string ResetId) ResolveDefaultProviderIds()
    {
        var auth = _userManager.GetAuthenticationProviders()
            .FirstOrDefault(p => p.Id is not null && p.Id.EndsWith(".DefaultAuthenticationProvider", StringComparison.Ordinal))?.Id
            ?? DefaultAuthenticationProviderId;
        var reset = _userManager.GetPasswordResetProviders()
            .FirstOrDefault(p => p.Id is not null && p.Id.EndsWith(".DefaultPasswordResetProvider", StringComparison.Ordinal))?.Id
            ?? DefaultPasswordResetProviderId;
        return (auth, reset);
    }

    private async Task DeleteDevicesAsync(Guid jellyfinUserId, List<string> errors)
    {
        // GetDevices returns raw entities; the DTO variants resolve the owner and throw once it is gone.
        var devices = _deviceManager.GetDevices(new DeviceQuery { UserId = jellyfinUserId });
        foreach (var device in devices.Items)
        {
            try
            {
                await _deviceManager.DeleteDevice(device).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "KeycloakSync: could not delete device {Device}.", device.DeviceId);
                errors.Add("device " + device.DeviceId + ": " + ex.Message);
            }
        }
    }
}
