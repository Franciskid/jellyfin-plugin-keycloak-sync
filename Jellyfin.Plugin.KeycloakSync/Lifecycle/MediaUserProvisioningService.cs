using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>"Create Media User" request.</summary>
public sealed class CreateMediaUserRequest
{
    /// <summary>Gets or sets the username (same in Keycloak and Jellyfin).</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Gets or sets the email.</summary>
    public string? Email { get; set; }

    /// <summary>Gets or sets the first name.</summary>
    public string? FirstName { get; set; }

    /// <summary>Gets or sets the last name.</summary>
    public string? LastName { get; set; }

    /// <summary>Gets or sets the initial password (set in Keycloak, non-temporary).</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether to migrate an existing Jellyfin user's PBKDF2 password
    /// hash into Keycloak instead of setting a new password (existing-user migration only, Guard SPI).
    /// </summary>
    public bool KeepExistingPassword { get; set; }

    /// <summary>Gets or sets a value indicating whether to grant the Seerr role and import into Seerr.</summary>
    public bool GrantSeerr { get; set; }

    /// <summary>Gets or sets a value indicating whether the user may later push password changes to Keycloak.</summary>
    public bool AllowPasswordSync { get; set; }
}

/// <summary>Outcome of provisioning.</summary>
public sealed class ProvisionResult
{
    /// <summary>Gets or sets a value indicating whether it worked.</summary>
    public bool Success { get; set; }

    /// <summary>Gets or sets the message.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid? JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Keycloak id.</summary>
    public string? KeycloakSub { get; set; }

    /// <summary>Gets or sets step-by-step notes.</summary>
    public List<string> Steps { get; set; } = new();
}

/// <summary>
/// Outbound lifecycle: the dashboard's "Create Media User" (primary provisioning path), JIT
/// provisioning queued by the provider, the opt-in native create hook, and Jellyfin-to-Keycloak
/// deletion. Every Keycloak mutation goes through <see cref="KeycloakClientRouter.GetMutatorAsync"/>
/// and, without a server-side guard, through <see cref="MutationGuardEvaluator"/> first.
/// </summary>
public sealed class MediaUserProvisioningService
{
    private readonly IUserManager _userManager;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly UserMutationService _mutations;
    private readonly LinkStore _links;
    private readonly SeerrSyncClient _seerr;
    private readonly SyncSuppressionRegistry _suppression;
    private readonly AuditLogStore _audit;
    private readonly KeycloakSyncPaths _paths;
    private readonly ILogger<MediaUserProvisioningService> _logger;

    /// <summary>Initializes a new instance of the <see cref="MediaUserProvisioningService"/> class.</summary>
    /// <param name="userManager">User manager.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="mutations">User mutations.</param>
    /// <param name="links">Links.</param>
    /// <param name="seerr">Seerr client.</param>
    /// <param name="suppression">Echo suppression.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    public MediaUserProvisioningService(
        IUserManager userManager,
        KeycloakClientRouter router,
        MutationGuardEvaluator guard,
        UserMutationService mutations,
        LinkStore links,
        SeerrSyncClient seerr,
        SyncSuppressionRegistry suppression,
        AuditLogStore audit,
        KeycloakSyncPaths paths,
        ILogger<MediaUserProvisioningService> logger)
    {
        _userManager = userManager;
        _router = router;
        _guard = guard;
        _mutations = mutations;
        _links = links;
        _seerr = seerr;
        _suppression = suppression;
        _audit = audit;
        _paths = paths;
        _logger = logger;
    }

    /// <summary>Creates a media-only Keycloak user, its Jellyfin user, the link, and the Seerr user.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<ProvisionResult> CreateMediaUserAsync(CreateMediaUserRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var config = Plugin.Config;
        var result = new ProvisionResult();
        var username = (request.Username ?? string.Empty).Trim();
        if (username.Length == 0 || string.IsNullOrEmpty(request.Password))
        {
            result.Message = "Username and password are required.";
            return result;
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null)
        {
            result.Message = "Creating Keycloak users is not available: " + mutator.Reason;
            return result;
        }

        if (_userManager.GetUserByName(username) is not null)
        {
            result.Message = $"A Jellyfin user named '{username}' already exists. Link it instead.";
            return result;
        }

        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        var existing = await reader.SearchUsersAsync(username, true, 2, cancellationToken).ConfigureAwait(false);
        if (existing.Any(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase)))
        {
            result.Message = $"A Keycloak user named '{username}' already exists. Link it instead.";
            return result;
        }

        var roles = new List<string> { config.JellyfinUserRole };
        if (request.GrantSeerr)
        {
            roles.Add(config.SeerrUserRole);
        }

        string sub;
        try
        {
            var created = await mutator.Client.CreateMediaUserAsync(
                new CreateKeycloakUserRequest
                {
                    Username = username,
                    Email = request.Email,
                    FirstName = request.FirstName,
                    LastName = request.LastName,
                    Password = request.Password,
                    RealmRoles = roles,
                    StagedEligibilityAudit = _guard.EvaluateStagedAsync
                },
                cancellationToken).ConfigureAwait(false);
            sub = created.Sub;
            _suppression.SuppressKeycloakUser(sub);
            result.KeycloakSub = sub;
            result.Steps.Add($"Keycloak user created ({mutator.Client.Mode}) in {config.ManagedGroupName} with {string.Join(", ", roles)} (password: {created.PasswordSetup}).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Message = "Keycloak refused to create the user: " + ex.Message;
            _audit.Write("provision.failed", result.Message, "warning", null, username);
            return result;
        }

        Guid? jellyfinUserId = null;
        try
        {
            // Created disabled with a random local password, so there is never a blank-password window.
            _suppression.SuppressJellyfinCreateUsername(username);
            var user = await _mutations.CreateLockedUserAsync(username).ConfigureAwait(false);
            jellyfinUserId = user.Id;
            _suppression.SuppressJellyfinCreate(user.Id);
            result.Steps.Add("Jellyfin user created (disabled until linked).");

            var keycloakUser = new KeycloakUser { Id = sub, Username = username, Email = request.Email, Enabled = true };
            var link = await _mutations.LinkAsync(user.Id, keycloakUser, createdByPlugin: true, initialPasswordDeadlineUtc: null, cancellationToken).ConfigureAwait(false);
            if (!link.Success)
            {
                throw new InvalidOperationException(link.Message);
            }

            await _links.ReviseAsync(
                user.Id,
                l =>
                {
                    l.HasJellyfinRole = true;
                    l.HasSeerrRole = request.GrantSeerr;
                    l.MediaOnly = true;
                    if (request.AllowPasswordSync)
                    {
                        // The account was just created by the media-only path, so it is eligible by construction.
                        l.AllowPasswordSyncToKeycloak = true;
                    }
                },
                cancellationToken).ConfigureAwait(false);

            var activated = await _mutations.ActivateNewUserAsync(user.Id, cancellationToken).ConfigureAwait(false);
            if (!activated.Success)
            {
                throw new InvalidOperationException(activated.Message);
            }

            result.Steps.Add("Linked and enabled; Jellyfin sign-in now goes through Keycloak.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Message = "Creating the Jellyfin side failed: " + ex.Message + ". Rolled back.";
            await RollbackAsync(mutator.Client, sub, jellyfinUserId, username).ConfigureAwait(false);
            _audit.Write("provision.failed", result.Message, "warning", jellyfinUserId, username, sub);
            return result;
        }

        if (request.GrantSeerr && _seerr.IsConfigured)
        {
            try
            {
                var seerrUser = await _seerr.GrantAsync(jellyfinUserId!.Value, null, cancellationToken).ConfigureAwait(false);
                if (seerrUser is not null)
                {
                    await _links.UpdateAsync(jellyfinUserId.Value, l => l.SeerrUserId = seerrUser.Id, cancellationToken).ConfigureAwait(false);
                    result.Steps.Add($"Imported into Seerr (user {seerrUser.Id}).");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result.Steps.Add("Seerr import failed (sync will retry): " + ex.Message);
            }
        }

        result.Success = true;
        result.JellyfinUserId = jellyfinUserId;
        result.Message = $"Created media user '{username}'.";
        _audit.Write("provision.created", string.Join(" ", result.Steps), "info", jellyfinUserId, username, sub);
        return result;
    }

    /// <summary>
    /// Creates a new media-only Keycloak user for an EXISTING unlinked Jellyfin user and links them,
    /// keeping the Jellyfin profile, watch history, favorites and paired devices intact.
    /// </summary>
    /// <param name="jellyfinUserId">The existing Jellyfin user id.</param>
    /// <param name="request">Keycloak account details (Username defaults to the Jellyfin username when blank).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<ProvisionResult> CreateKeycloakAccountForExistingUserAsync(Guid jellyfinUserId, CreateMediaUserRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var config = Plugin.Config;
        var result = new ProvisionResult();

        var jfUser = _userManager.GetUserById(jellyfinUserId);
        if (jfUser is null)
        {
            result.Message = "Jellyfin user not found.";
            return result;
        }

        if (_links.GetByJellyfinUserId(jellyfinUserId) is not null)
        {
            result.Message = $"'{jfUser.Username}' is already linked to a Keycloak account.";
            return result;
        }

        var isAdmin = jfUser.HasPermission(PermissionKind.IsAdministrator);
        if (isAdmin && !_mutations.AnotherEnabledLocalAdminRemains(jellyfinUserId))
        {
            result.Message = "At least one enabled administrator must stay on local sign-in (break-glass). Create or enable another local administrator first.";
            return result;
        }

        var kcUsername = string.IsNullOrWhiteSpace(request.Username) ? jfUser.Username.Trim() : request.Username.Trim();
        if (kcUsername.Length == 0)
        {
            result.Message = "Keycloak username is required.";
            return result;
        }

        var hasNewPassword = !string.IsNullOrEmpty(request.Password);
        if (request.KeepExistingPassword && hasNewPassword)
        {
            result.Message = "Choose either keeping the existing Jellyfin password or entering a new password, not both.";
            return result;
        }

        if (!request.KeepExistingPassword && !hasNewPassword)
        {
            result.Message = "Keycloak username and initial password are required.";
            return result;
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null)
        {
            result.Message = "Creating Keycloak users is not available: " + mutator.Reason;
            return result;
        }

        ImportedPasswordHash? importedHash = null;
        if (request.KeepExistingPassword)
        {
            if (!mutator.HasCapability("password-hash-import"))
            {
                result.Message = "Keeping existing Jellyfin passwords requires the updated Guard SPI in Keycloak.";
                return result;
            }

            // Read and parse Jellyfin's stored PBKDF2 hash BEFORE LinkAsync scrubs the local hash.
            if (!JellyfinPasswordHashParser.TryParse(jfUser.Password, out importedHash) || importedHash is null)
            {
                result.Message = $"'{jfUser.Username}' does not have a migratable PBKDF2 password in Jellyfin (it may be blank or legacy). Enter a new initial password instead.";
                return result;
            }
        }

        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        var existing = await reader.SearchUsersAsync(kcUsername, true, 2, cancellationToken).ConfigureAwait(false);
        if (existing.Any(u => string.Equals(u.Username, kcUsername, StringComparison.OrdinalIgnoreCase)))
        {
            result.Message = $"A Keycloak user named '{kcUsername}' already exists. Use Link instead.";
            return result;
        }

        var roles = new List<string> { config.JellyfinUserRole };
        if (!isAdmin && request.GrantSeerr)
        {
            roles.Add(config.SeerrUserRole);
        }

        string sub;
        string passwordSetup;
        try
        {
            var created = await mutator.Client.CreateMediaUserAsync(
                new CreateKeycloakUserRequest
                {
                    Username = kcUsername,
                    Email = request.Email,
                    FirstName = request.FirstName,
                    LastName = request.LastName,
                    Password = request.KeepExistingPassword ? null : request.Password,
                    PasswordHash = importedHash,
                    RealmRoles = roles,
                    StagedEligibilityAudit = _guard.EvaluateStagedAsync
                },
                cancellationToken).ConfigureAwait(false);
            sub = created.Sub;
            passwordSetup = created.PasswordSetup;
            _suppression.SuppressKeycloakUser(sub);
            result.KeycloakSub = sub;
            result.Steps.Add($"Keycloak user '{kcUsername}' created ({mutator.Client.Mode}) in {config.ManagedGroupName} with {string.Join(", ", roles)} (password: {passwordSetup}).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Message = "Keycloak refused to create the user: " + ex.Message;
            _audit.Write("provision.existing_failed", result.Message, "warning", jellyfinUserId, jfUser.Username);
            return result;
        }

        MutationResult link;
        try
        {
            var keycloakUser = new KeycloakUser { Id = sub, Username = kcUsername, Email = request.Email, Enabled = true };
            link = await _mutations.LinkAsync(jellyfinUserId, keycloakUser, createdByPlugin: true, initialPasswordDeadlineUtc: null, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            link = MutationResult.Refused(ex.Message);
        }

        if (!link.Success)
        {
            result.Message = "Linking the existing Jellyfin user failed: " + link.Message + ". The new Keycloak user was rolled back (your Jellyfin user was not changed).";
            // Roll back ONLY the newly created Keycloak user — never delete the existing Jellyfin user!
            await RollbackAsync(mutator.Client, sub, jellyfinUserId: null, kcUsername).ConfigureAwait(false);
            _audit.Write("provision.existing_failed", result.Message, "warning", jellyfinUserId, jfUser.Username, sub);
            return result;
        }

        // From here on the existing Jellyfin user is linked and on Keycloak sign-in (its local hash is
        // scrubbed): the new Keycloak account is its only way to sign in, so it is never rolled back.
        // Deleting it would leave a link to a deleted account, which inbound sync would then disable.
        try
        {
            await _links.ReviseAsync(
                jellyfinUserId,
                l =>
                {
                    l.HasJellyfinRole = true;
                    l.HasSeerrRole = !isAdmin && request.GrantSeerr;
                    l.MediaOnly = !isAdmin;
                    if (!isAdmin && request.AllowPasswordSync)
                    {
                        l.AllowPasswordSyncToKeycloak = true;
                    }
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "KeycloakSync: {User} is linked but its link details could not be saved; the next sync refreshes them.", jfUser.Username);
            result.Steps.Add("Linked, but saving the link details failed (" + ex.Message + "); the next sync refreshes roles and media-only status. Check the password-sync switch on the Users tab.");
        }

        result.Steps.Add(string.Equals(passwordSetup, "hash_imported", StringComparison.Ordinal)
            ? $"Linked existing Jellyfin user '{jfUser.Username}'; their existing password was migrated to Keycloak (watch history and devices kept)."
            : $"Linked existing Jellyfin user '{jfUser.Username}'; sign-in now uses the new Keycloak password (watch history and devices kept).");

        if (!isAdmin && request.GrantSeerr && _seerr.IsConfigured)
        {
            try
            {
                var seerrUser = await _seerr.GrantAsync(jellyfinUserId, null, cancellationToken).ConfigureAwait(false);
                if (seerrUser is not null)
                {
                    await _links.UpdateAsync(jellyfinUserId, l => l.SeerrUserId = seerrUser.Id, cancellationToken).ConfigureAwait(false);
                    result.Steps.Add($"Imported into Seerr (user {seerrUser.Id}).");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result.Steps.Add("Seerr import failed (sync will retry): " + ex.Message);
            }
        }

        result.Success = true;
        result.JellyfinUserId = jellyfinUserId;
        result.Message = $"Created Keycloak account '{kcUsername}' and linked '{jfUser.Username}'.";
        _audit.Write("provision.existing_created", string.Join(" ", result.Steps), "info", jellyfinUserId, jfUser.Username, sub);
        return result;
    }

    /// <summary>
    /// JIT provisioning queued by the provider after a verified ROPC sign-in of an unknown, unlinked
    /// Keycloak user with the Jellyfin role (only when <c>AllowJitUserCreation</c> is on).
    /// </summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="username">The candidate username.</param>
    /// <param name="email">The email.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task ProvisionJitAsync(string sub, string username, string? email, CancellationToken cancellationToken)
    {
        if (!Plugin.Config.AllowJitUserCreation || _links.GetBySub(sub) is not null)
        {
            return;
        }

        if (_userManager.GetUserByName(username) is not null)
        {
            _audit.Write("provision.jit_refused", $"A Jellyfin user named '{username}' appeared meanwhile; not linked.", "warning", null, username, sub);
            return;
        }

        _suppression.SuppressJellyfinCreateUsername(username);
        var user = await _mutations.CreateLockedUserAsync(username).ConfigureAwait(false);
        _suppression.SuppressJellyfinCreate(user.Id);
        var link = await _mutations.LinkAsync(user.Id, new KeycloakUser { Id = sub, Username = username, Email = email, Enabled = true }, false, null, cancellationToken).ConfigureAwait(false);
        var activated = link.Success ? await _mutations.ActivateNewUserAsync(user.Id, cancellationToken).ConfigureAwait(false) : link;
        if (!activated.Success)
        {
            _audit.Write("provision.jit_failed", activated.Message, "warning", user.Id, username, sub);
            await _mutations.DeleteAsync(user.Id, "JIT rollback", false, cancellationToken).ConfigureAwait(false);
            return;
        }

        _audit.Write("provision.jit", $"Created Jellyfin user '{username}' for Keycloak user {sub} on first sign-in.", "info", user.Id, username, sub);
    }

    /// <summary>
    /// Opt-in native "Add user" hook: mirrors a Jellyfin-created user into Keycloak and links it, opening
    /// the single-use initial-password window.
    /// </summary>
    /// <param name="jellyfinUserId">The new Jellyfin user.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task ProvisionFromNativeCreateAsync(Guid jellyfinUserId, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var user = _userManager.GetUserById(jellyfinUserId);
        if (user is null || _links.GetByJellyfinUserId(jellyfinUserId) is not null)
        {
            return;
        }

        // Re-check in the worker: the user may have been hidden, renamed or turned into an admin since the event.
        if (!config.EnableNativeCreateHook || JellyfinUserEventConsumer.IsExcluded(user, _paths.PluginConfigurationsPath))
        {
            _audit.Write("provision.native_skipped", "Native create hook skipped (excluded, hidden, admin or hook off at processing time).", "info", jellyfinUserId, user.Username);
            return;
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null)
        {
            throw new InvalidOperationException("Native create hook is on but outbound mutations are unavailable: " + mutator.Reason);
        }

        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        var existing = await reader.SearchUsersAsync(user.Username, true, 2, cancellationToken).ConfigureAwait(false);
        if (existing.Any(u => string.Equals(u.Username, user.Username, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"A Keycloak user named '{user.Username}' already exists; link it manually.");
        }

        var created = await mutator.Client.CreateMediaUserAsync(
            new CreateKeycloakUserRequest { Username = user.Username, RealmRoles = new List<string> { config.JellyfinUserRole }, StagedEligibilityAudit = _guard.EvaluateStagedAsync },
            cancellationToken).ConfigureAwait(false);
        var sub = created.Sub;
        _suppression.SuppressKeycloakUser(sub);

        // The window is anchored on Keycloak's own creation time, not on when this worker ran.
        var window = TimeSpan.FromSeconds(Math.Clamp(config.InitialPasswordWindowSeconds, 10, 600));
        var lookup = await reader.LookupUserAsync(sub, cancellationToken).ConfigureAwait(false);
        var createdAt = lookup.User?.CreatedTimestamp is { } ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime : DateTime.UtcNow;
        var deadline = createdAt + window;
        var link = await _mutations.LinkAsync(jellyfinUserId, new KeycloakUser { Id = sub, Username = user.Username, Enabled = true }, true, deadline, cancellationToken).ConfigureAwait(false);
        if (!link.Success)
        {
            await RollbackAsync(mutator.Client, sub, null, user.Username).ConfigureAwait(false);
            throw new InvalidOperationException(link.Message);
        }

        _audit.Write("provision.native", $"Mirrored new Jellyfin user into Keycloak; set its password within {window.TotalSeconds:0} s.", "info", jellyfinUserId, user.Username, sub);
    }

    /// <summary>
    /// Jellyfin user deleted: delete the Keycloak user only when the per-user double-security flag is
    /// on AND the account passes the media-only audit (or the Guard SPI enforces it server-side).
    /// </summary>
    /// <param name="removed">The link of the deleted user.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task DeleteKeycloakUserAsync(LinkRecord removed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(removed);
        if (!removed.AllowKeycloakDelete)
        {
            _audit.Write("kc.delete_skipped", "Jellyfin user deleted; Keycloak user kept (per-user delete flag off).", "info", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
            return;
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null)
        {
            _audit.Write("kc.delete_refused", "Keycloak delete unavailable: " + mutator.Reason, "warning", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
            return;
        }

        if (!mutator.ServerSideEnforced)
        {
            var evaluation = await _guard.EvaluateAsync(removed.KeycloakSub, cancellationToken).ConfigureAwait(false);
            if (!evaluation.Eligible)
            {
                _audit.Write("kc.delete_refused", "Keycloak delete refused by the media-only audit: " + string.Join("; ", evaluation.Blockers), "critical", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
                return;
            }
        }

        _suppression.SuppressKeycloakUser(removed.KeycloakSub);
        try
        {
            await mutator.Client.DeleteUserAsync(removed.KeycloakSub, cancellationToken).ConfigureAwait(false);
        }
        catch (KeycloakApiException ex) when (ex.StatusCode == 404 && ex.GuardError?.IsUserNotFound == true)
        {
            _audit.Write("kc.delete_skipped", "Keycloak user was already gone.", "info", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
            return;
        }
        catch (KeycloakApiException ex) when (ex.StatusCode == 403)
        {
            var reasons = ex.GuardError?.RefusalReasons is { Count: > 0 } r ? string.Join("; ", r) : ex.Message;
            _audit.Write("kc.delete_refused", "Keycloak refused the delete: " + reasons, "critical", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
            return;
        }

        _audit.Write("kc.deleted", "Keycloak user deleted after its Jellyfin user was deleted.", "critical", removed.JellyfinUserId, removed.KeycloakUsername, removed.KeycloakSub);
    }

    /// <summary>
    /// Grants and/or revokes allowlisted media roles (e.g. <c>jellyfin-user</c>, <c>seerr-user</c>)
    /// directly in Keycloak for a linked Jellyfin user via the Guard SPI.
    /// </summary>
    /// <param name="jellyfinUserId">The linked Jellyfin user id.</param>
    /// <param name="grant">Media roles to grant.</param>
    /// <param name="revoke">Media roles to revoke.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<MutationResult> UpdateMediaRolesAsync(Guid jellyfinUserId, IReadOnlyList<string>? grant, IReadOnlyList<string>? revoke, CancellationToken cancellationToken)
    {
        var jfUser = _userManager.GetUserById(jellyfinUserId);
        var link = _links.GetByJellyfinUserId(jellyfinUserId);
        if (jfUser is null || link is null)
        {
            return MutationResult.Refused("User is not linked to Keycloak.");
        }

        var grantList = (grant ?? Array.Empty<string>()).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.Ordinal).ToList();
        var revokeList = (revoke ?? Array.Empty<string>()).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.Ordinal).ToList();
        if (grantList.Count == 0 && revokeList.Count == 0)
        {
            return MutationResult.Refused("Specify at least one media role to grant or revoke.");
        }

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null || !mutator.HasCapability("media-roles"))
        {
            return MutationResult.Refused("Updating Keycloak roles directly requires the updated Guard SPI.");
        }

        var config = Plugin.Config;
        _suppression.SuppressKeycloakUser(link.KeycloakSub);
        GuardSpiVerdict verdict;
        try
        {
            verdict = await mutator.Client.UpdateMediaRolesAsync(link.KeycloakSub, grantList, revokeList, cancellationToken).ConfigureAwait(false);
        }
        catch (KeycloakApiException ex)
        {
            var detail = ex.GuardError?.Describe() ?? ex.Message;
            _audit.Write("user.media_roles_refused", $"Keycloak refused role update (grant=[{string.Join(", ", grantList)}] revoke=[{string.Join(", ", revokeList)}]): {detail}", "warning", jfUser.Id, jfUser.Username, link.KeycloakSub);
            return MutationResult.Refused(detail);
        }

        var isAdmin = jfUser.HasPermission(PermissionKind.IsAdministrator);
        var hasJf = verdict.EffectiveRealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
        var hasSeerr = verdict.EffectiveRealmRoles.Contains(config.SeerrUserRole, StringComparer.Ordinal);
        await _links.UpdateAsync(
            jellyfinUserId,
            l =>
            {
                l.KeycloakUsername = verdict.User.Username;
                l.KeycloakEmail = verdict.User.Email;
                l.KeycloakEnabled = verdict.User.Enabled;
                l.HasJellyfinRole = hasJf;
                l.HasSeerrRole = hasSeerr;
                l.MediaOnly = !isAdmin && verdict.Eligible;
                l.EligibilityBlockers = verdict.RefusalReasons.ToList();
                l.LastSyncedUtc = DateTime.UtcNow;
            },
            cancellationToken).ConfigureAwait(false);

        var summary = new List<string>();
        if (grantList.Count > 0)
        {
            summary.Add("granted " + string.Join(", ", grantList));
        }

        if (revokeList.Count > 0)
        {
            summary.Add("revoked " + string.Join(", ", revokeList));
        }

        if (!isAdmin
            && _seerr.IsConfigured
            && !string.IsNullOrWhiteSpace(config.SeerrUserRole)
            && grantList.Contains(config.SeerrUserRole, StringComparer.Ordinal)
            && verdict.User.Enabled
            && hasJf
            && hasSeerr)
        {
            try
            {
                var seerrUser = await _seerr.GrantAsync(jellyfinUserId, link.SeerrUserId, cancellationToken).ConfigureAwait(false);
                if (seerrUser is not null)
                {
                    await _links.UpdateAsync(
                        jellyfinUserId,
                        l =>
                        {
                            l.SeerrUserId = seerrUser.Id;
                            l.SeerrRevokedByPlugin = false;
                        },
                        cancellationToken).ConfigureAwait(false);
                    summary.Add("synced Seerr access");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                summary.Add("Seerr sync pending (" + ex.Message + ")");
            }
        }

        var message = $"Updated Keycloak roles for '{jfUser.Username}': {string.Join("; ", summary)}.";
        _audit.Write("user.media_roles", message, "info", jfUser.Id, jfUser.Username, link.KeycloakSub);
        return MutationResult.Ok(message);
    }

    private async Task RollbackAsync(IKeycloakAdminClient mutator, string sub, Guid? jellyfinUserId, string username)
    {
        if (jellyfinUserId is { } id)
        {
            try
            {
                await _mutations.DeleteAsync(id, "provisioning rollback", false, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "KeycloakSync: rollback could not delete Jellyfin user {User}.", username);
            }
        }

        try
        {
            _suppression.SuppressKeycloakUser(sub);
            await mutator.DeleteUserAsync(sub, CancellationToken.None).ConfigureAwait(false);
        }
        catch (KeycloakApiException ex) when (ex.StatusCode == 404 && ex.GuardError?.IsUserNotFound == true)
        {
            _logger.LogDebug(ex, "KeycloakSync: rollback found Keycloak user {Sub} already gone.", sub);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "KeycloakSync: rollback could not delete Keycloak user {User} ({Sub}).", username, sub);
        }
    }
}
