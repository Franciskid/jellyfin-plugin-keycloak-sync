using System;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Library;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Auth;

/// <summary>
/// Signs Keycloak-linked Jellyfin users in with Keycloak's Direct Access Grant, so every client
/// that sends a username and password (TV, mobile, desktop, web, Seerr) keeps working.
/// <para>
/// Rules (plan §4.1, P0-2/P0-9): admins never authenticate here; unknown or unlinked names fail
/// locally with zero Keycloak calls unless JIT is explicitly on; ROPC always uses the linked
/// Keycloak username refreshed by <c>sub</c>, never the raw typed text; the token is verified
/// (JWKS signature, <c>iss</c>, <c>azp</c>, <c>typ</c>, <c>exp</c>/<c>nbf</c>, <c>sub</c>, Jellyfin role)
/// and its refresh token revoked immediately; the result is always the linked Jellyfin user's
/// current username. This class runs while Jellyfin holds its user lock: it takes no plugin lock
/// and never writes through <see cref="IUserManager"/>; side effects go to <see cref="BackgroundWorkQueue"/>.
/// </para>
/// </summary>
public sealed class KeycloakAuthenticationProvider : IAuthenticationProvider, IRequiresResolvedUser
{
    private static readonly Regex TotpSuffix = new("^(?<pw>.+)(?<otp>[0-9]{6})$", RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private readonly IServiceProvider _services;
    private readonly LinkStore _links;
    private readonly KeycloakTokenService _tokens;
    private readonly JwksJwtValidator _validator;
    private readonly OidcDiscoveryService _discovery;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly AuthRateLimiter _rateLimiter;
    private readonly BackgroundWorkQueue _queue;
    private readonly AuditLogStore _audit;
    private readonly TimeProvider _time;
    private readonly ILogger<KeycloakAuthenticationProvider> _logger;

    /// <summary>Initializes a new instance of the <see cref="KeycloakAuthenticationProvider"/> class.</summary>
    /// <param name="services">Service provider (resolves <see cref="IUserManager"/> lazily: Jellyfin builds it from the providers).</param>
    /// <param name="links">Links.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="validator">JWT validator.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="rateLimiter">Rate limiter.</param>
    /// <param name="queue">Background queue.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public KeycloakAuthenticationProvider(
        IServiceProvider services,
        LinkStore links,
        KeycloakTokenService tokens,
        JwksJwtValidator validator,
        OidcDiscoveryService discovery,
        KeycloakClientRouter router,
        MutationGuardEvaluator guard,
        AuthRateLimiter rateLimiter,
        BackgroundWorkQueue queue,
        AuditLogStore audit,
        TimeProvider time,
        ILogger<KeycloakAuthenticationProvider> logger)
    {
        _services = services;
        _links = links;
        _tokens = tokens;
        _validator = validator;
        _discovery = discovery;
        _router = router;
        _guard = guard;
        _rateLimiter = rateLimiter;
        _queue = queue;
        _audit = audit;
        _time = time;
        _logger = logger;
    }

    /// <summary>Gets the id Jellyfin stores on users of this provider (the type's full name).</summary>
    public static string ProviderId => typeof(KeycloakAuthenticationProvider).FullName!;

    /// <inheritdoc />
    public string Name => "Keycloak (Keycloak Sync)";

    /// <inheritdoc />
    public bool IsEnabled => true;

    /// <inheritdoc />
    public Task<ProviderAuthenticationResult> Authenticate(string username, string password)
        => Authenticate(username, password, null);

    /// <inheritdoc />
    public async Task<ProviderAuthenticationResult> Authenticate(string username, string password, User? resolvedUser)
    {
        var config = Plugin.Config;
        var clientIp = ClientIp();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Clamp(config.HttpTimeoutSeconds * 2, 10, 60)));

        if (resolvedUser is not null)
        {
            return await AuthenticateResolvedAsync(username, password, resolvedUser, clientIp, config, cts.Token).ConfigureAwait(false);
        }

        return await AuthenticateUnresolvedAsync(username, password, clientIp, config, cts.Token).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task ChangePassword(User user, string newPassword)
    {
        ArgumentNullException.ThrowIfNull(user);

        // No IUserManager writes and no plugin locks here: Jellyfin holds its user lock and saves
        // the entity itself after this returns.
        if (user.HasPermission(PermissionKind.IsAdministrator))
        {
            throw new InvalidOperationException("Administrators never change passwords through Keycloak.");
        }

        var link = _links.GetByJellyfinUserId(user.Id)
            ?? throw new InvalidOperationException("This account is not linked to Keycloak.");
        var now = _time.GetUtcNow().UtcDateTime;
        var windowOpen = _links.IsInitialPasswordWindowOpen(user.Id, now);

        if (string.IsNullOrWhiteSpace(newPassword))
        {
            if (windowOpen)
            {
                // "No initial password supplied yet" (e.g. CreateUserByName with Password: ""): a no-op, not a 500.
                return;
            }

            throw new InvalidOperationException("Blank passwords are refused for Keycloak accounts.");
        }

        // The exact gates the Dry-Run simulator renders (AccessGates.PasswordSync): local ones first, so
        // a refused change makes no Keycloak call at all.
        if (AccessGates.FirstFailure(AccessGates.PasswordSyncLocal(user, link, windowOpen)) is { } localFailure)
        {
            throw PasswordGateRefusal(localFailure);
        }

        var mutator = await _router.GetMutatorAsync(CancellationToken.None).ConfigureAwait(false);
        var evaluation = mutator.Available ? await _guard.EvaluateAsync(link.KeycloakSub, CancellationToken.None).ConfigureAwait(false) : null;
        if (AccessGates.FirstFailure(AccessGates.PasswordSync(user, link, windowOpen, mutator, evaluation)) is { } failure)
        {
            if (failure.Gate == AccessGates.MediaOnlyGate)
            {
                _audit.Write("password.refused", "Password sync refused: " + failure.Detail, "warning", user.Id, user.Username, link.KeycloakSub);
            }

            throw PasswordGateRefusal(failure);
        }

        // Every gate passed: only now is the single-use window consumed (atomically).
        var usingInitialWindow = !link.AllowPasswordSyncToKeycloak && _links.TryConsumeInitialPasswordWindow(user.Id, now);
        if (!link.AllowPasswordSyncToKeycloak && !usingInitialWindow)
        {
            throw new InvalidOperationException("Password sync to Keycloak is off for this account. Change it in Keycloak: " + AccountConsoleUrl(Plugin.Config));
        }

        await mutator.Client!.SetPasswordAsync(link.KeycloakSub, newPassword, CancellationToken.None).ConfigureAwait(false);
        _audit.Write("password.synced", usingInitialWindow ? "Initial password set in Keycloak." : "Password pushed to Keycloak.", "info", user.Id, user.Username, link.KeycloakSub);

        if (usingInitialWindow)
        {
            // Persist the consumption before returning (a dropped queue item must not reopen the window after a restart).
            await _links.UpdateAsync(user.Id, l => l.InitialPasswordDeadlineUtc = null, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>The Keycloak Account Console URL users are sent to.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The URL.</returns>
    internal static string AccountConsoleUrl(PluginConfiguration config)
        => HttpHelpers.TrimSlash(config.KeycloakPublicUrl) + "/realms/" + Uri.EscapeDataString((config.Realm ?? string.Empty).Trim()) + "/account/";

    private static AuthenticationException Refuse(string message) => new(message);

    private static InvalidOperationException PasswordGateRefusal(AccessGate failure)
    {
        var console = AccountConsoleUrl(Plugin.Config);
        return failure.Gate switch
        {
            AccessGates.NotAdministratorGate => new InvalidOperationException("Administrators never change passwords through Keycloak."),
            AccessGates.PasswordSwitchGate => new InvalidOperationException("Password sync to Keycloak is off for this account. Change it in Keycloak: " + console),
            AccessGates.OutboundBackendGate => new InvalidOperationException("Outbound password sync is not available (" + failure.Detail + "). Change it in Keycloak: " + console),
            AccessGates.MediaOnlyGate => new InvalidOperationException("This Keycloak account is not media-only; its password can only be changed in Keycloak."),
            _ => new InvalidOperationException("Password sync refused (" + failure.Gate + ": " + failure.Detail + ").")
        };
    }

    private async Task<ProviderAuthenticationResult> AuthenticateResolvedAsync(string typed, string password, User resolvedUser, string? clientIp, PluginConfiguration config, CancellationToken cancellationToken)
    {
        // 1-3: local checks before any network call.
        if (resolvedUser.HasPermission(PermissionKind.IsAdministrator))
        {
            _audit.Write("auth.refused", "Administrator accounts never sign in through Keycloak.", "warning", resolvedUser.Id, resolvedUser.Username);
            throw Refuse("Administrators sign in with their local password.");
        }

        if (resolvedUser.HasPermission(PermissionKind.IsDisabled))
        {
            throw Refuse("This account is disabled.");
        }

        if (!string.Equals(resolvedUser.AuthenticationProviderId, ProviderId, StringComparison.Ordinal))
        {
            _audit.Write("auth.refused", "Account is not on Keycloak sign-in; no Keycloak call made.", "warning", resolvedUser.Id, resolvedUser.Username);
            throw Refuse("This account does not sign in through Keycloak.");
        }

        var link = _links.GetByJellyfinUserId(resolvedUser.Id);
        if (link is null)
        {
            _audit.Write("auth.refused", "Account uses the Keycloak provider but is not linked; no Keycloak call made.", "warning", resolvedUser.Id, resolvedUser.Username);
            throw Refuse("This account is not linked to Keycloak.");
        }

        // 4: rate limit, keyed on the linked identity so different spellings share one budget.
        CheckRateLimit(link.KeycloakSub, clientIp, config, resolvedUser.Id, resolvedUser.Username);

        var keycloakUsername = await RefreshKeycloakUsernameAsync(link, cancellationToken).ConfigureAwait(false);
        await RopcAndValidateAsync(keycloakUsername, password, link.KeycloakSub, config, resolvedUser.Id, resolvedUser.Username, cancellationToken).ConfigureAwait(false);

        _rateLimiter.Reset(link.KeycloakSub);
        QueueSnapshotRefresh(link, keycloakUsername);
        _audit.Write("auth.success", "Signed in through Keycloak.", "info", resolvedUser.Id, resolvedUser.Username, link.KeycloakSub);
        return new ProviderAuthenticationResult { Username = resolvedUser.Username, DisplayName = resolvedUser.Username };
    }

    private async Task<ProviderAuthenticationResult> AuthenticateUnresolvedAsync(string typed, string password, string? clientIp, PluginConfiguration config, CancellationToken cancellationToken)
    {
        // One budget per identity: an alias of a linked account shares the account's budget.
        var link = _links.FindByKeycloakIdentifier(typed);
        var rateKey = link?.KeycloakSub ?? typed;
        CheckRateLimit(rateKey, clientIp, config, null, typed);

        if (link is not null)
        {
            if (!config.AllowUnresolvedAliasLogin)
            {
                // Zero Keycloak calls: alias sign-in is off, the user must type their Jellyfin username.
                _audit.Write("auth.refused", $"'{typed}' is a Keycloak alias of a linked account and alias sign-in is off.", "info", link.JellyfinUserId, typed, link.KeycloakSub);
                throw Refuse("Unknown user.");
            }

            var user = UserManager.GetUserById(link.JellyfinUserId) ?? throw Refuse("Linked Jellyfin account no longer exists.");
            EnsureLinkedUserUsable(user, typed);
            var keycloakUsername = await RefreshKeycloakUsernameAsync(link, cancellationToken).ConfigureAwait(false);
            await RopcAndValidateAsync(keycloakUsername, password, link.KeycloakSub, config, user.Id, user.Username, cancellationToken).ConfigureAwait(false);
            _rateLimiter.Reset(rateKey);
            QueueSnapshotRefresh(link, keycloakUsername);
            _audit.Write("auth.success", $"Signed in through Keycloak as '{typed}'.", "info", user.Id, user.Username, link.KeycloakSub);
            return new ProviderAuthenticationResult { Username = user.Username, DisplayName = user.Username };
        }

        if (!config.AllowJitUserCreation)
        {
            // Zero Keycloak calls for unknown names: protects Keycloak's per-user brute-force counter
            // and Jellyfin's global Guid.Empty lock.
            throw Refuse("Unknown user.");
        }

        var token = await RopcAndValidateAsync(typed, password, null, config, null, typed, cancellationToken).ConfigureAwait(false);
        var bySub = _links.GetBySub(token.Subject);
        if (bySub is not null)
        {
            if (!config.AllowUnresolvedAliasLogin)
            {
                _audit.Write("auth.refused", $"'{typed}' authenticated as an already linked Keycloak user but alias sign-in is off.", "info", bySub.JellyfinUserId, typed, bySub.KeycloakSub);
                throw Refuse("Sign in with your Jellyfin username.");
            }

            var linkedUser = UserManager.GetUserById(bySub.JellyfinUserId) ?? throw Refuse("Linked Jellyfin account no longer exists.");
            EnsureLinkedUserUsable(linkedUser, typed);
            _rateLimiter.Reset(typed);
            QueueSnapshotRefresh(bySub, token.PreferredUsername ?? bySub.KeycloakUsername);
            return new ProviderAuthenticationResult { Username = linkedUser.Username, DisplayName = linkedUser.Username };
        }

        var candidate = token.PreferredUsername ?? typed;
        if (UserManager.GetUserByName(candidate) is not null)
        {
            // Never hand back an existing unlinked (or admin) account: Jellyfin would rewrite its provider.
            _audit.Write("auth.refused", $"JIT refused: a Jellyfin user named '{candidate}' already exists and is not linked.", "warning", null, candidate, token.Subject);
            throw Refuse("A Jellyfin account with this name already exists and is not linked.");
        }

        // Creating the user here would write through IUserManager under Jellyfin's lock, so
        // provisioning runs on the background queue and the user signs in again a moment later.
        var sub = token.Subject!;
        var email = token.Email;
        if (!_queue.TryEnqueue("jit-provision", ct => _services.GetRequiredService<MediaUserProvisioningService>().ProvisionJitAsync(sub, candidate, email, ct)))
        {
            throw Refuse("The server is busy. Please try again in a moment.");
        }

        _audit.Write("auth.jit", $"Provisioning Jellyfin user '{candidate}' for Keycloak user {sub}; the user must sign in again.", "info", null, candidate, sub);
        throw Refuse("Your account is being set up. Please sign in again in a few seconds.");
    }

    private IUserManager UserManager => _services.GetRequiredService<IUserManager>();

    private void EnsureLinkedUserUsable(User user, string typed)
    {
        if (user.HasPermission(PermissionKind.IsAdministrator))
        {
            _audit.Write("auth.refused", $"'{typed}' maps to an administrator; refused.", "warning", user.Id, user.Username);
            throw Refuse("Administrators sign in with their local password.");
        }

        if (user.HasPermission(PermissionKind.IsDisabled))
        {
            throw Refuse("This account is disabled.");
        }

        if (!string.Equals(user.AuthenticationProviderId, ProviderId, StringComparison.Ordinal))
        {
            // Returning this username would make Jellyfin silently switch the account to this provider.
            _audit.Write("auth.refused", $"'{typed}' maps to a linked account that is not on Keycloak sign-in; refused.", "warning", user.Id, user.Username);
            throw Refuse("This account does not sign in through Keycloak.");
        }
    }

    private void CheckRateLimit(string key, string? clientIp, PluginConfiguration config, Guid? userId, string? username)
    {
        var decision = _rateLimiter.TryAcquire(key, clientIp, config.RateLimitPerUsername, config.RateLimitPerIp, TimeSpan.FromSeconds(Math.Max(10, config.RateLimitWindowSeconds)));
        if (!decision.Allowed)
        {
            _audit.Write("auth.ratelimited", $"{decision.Reason} (retry in {Math.Ceiling(decision.RetryAfter.TotalSeconds)} s, ip {clientIp ?? "?"}).", "warning", userId, username);
            throw Refuse("Too many sign-in attempts. Try again later.");
        }
    }

    private async Task<string> RefreshKeycloakUsernameAsync(LinkRecord link, CancellationToken cancellationToken)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            var reader = await _router.GetReaderAsync(cts.Token).ConfigureAwait(false);
            var lookup = await reader.LookupUserAsync(link.KeycloakSub, cts.Token).ConfigureAwait(false);
            switch (lookup.Status)
            {
                case KeycloakLookupStatus.Found when lookup.User is not null:
                    if (!lookup.User.Enabled)
                    {
                        throw Refuse("This account is disabled in Keycloak.");
                    }

                    return lookup.User.Username;
                case KeycloakLookupStatus.UserNotFound:
                    throw Refuse("The linked Keycloak account no longer exists.");
                case KeycloakLookupStatus.Protected:
                    _audit.Write("auth.refused", "The linked Keycloak account is a protected service account.", "warning", link.JellyfinUserId, link.KeycloakUsername, link.KeycloakSub);
                    throw Refuse("This account cannot sign in through Keycloak.");
            }

            // Indeterminate (Error, OtherNotFound, Found without a body): the identity behind the cached
            // username is uncertain (it may have been renamed and reused), so fail closed rather than
            // send this password to whoever holds that name now.
            _logger.LogWarning("KeycloakSync: Keycloak lookup of {Sub} was indeterminate ({Status}); sign-in refused.", link.KeycloakSub, lookup.Status);
        }
        catch (AuthenticationException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogWarning(ex, "KeycloakSync: could not confirm the Keycloak identity of {Sub}; sign-in refused.", link.KeycloakSub);
        }

        _audit.Write("auth.refused", "Keycloak identity could not be confirmed (lookup indeterminate); no password was sent.", "warning", link.JellyfinUserId, link.KeycloakUsername, link.KeycloakSub);
        throw Refuse("Keycloak is unavailable.");
    }

    private async Task<JwtValidationResult> RopcAndValidateAsync(string keycloakUsername, string password, string? expectedSub, PluginConfiguration config, Guid? userId, string? username, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw Refuse("A password is required.");
        }

        OidcEndpoints endpoints;
        try
        {
            endpoints = await _discovery.GetTrustedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "KeycloakSync: Keycloak is not reachable or not trusted.");
            throw Refuse("Keycloak is unavailable.");
        }

        var sendPassword = password;
        string? totp = null;
        if (config.EnableTotpSuffix)
        {
            var match = TotpSuffix.Match(password);
            if (match.Success)
            {
                sendPassword = match.Groups["pw"].Value;
                totp = match.Groups["otp"].Value;
            }
        }

        RopcResult ropc;
        try
        {
            ropc = await _tokens.PasswordGrantAsync(keycloakUsername, sendPassword, totp, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "KeycloakSync: the Keycloak token endpoint failed.");
            throw Refuse("Keycloak is unavailable.");
        }

        try
        {
            if (!ropc.Success || string.IsNullOrEmpty(ropc.AccessToken))
            {
                _audit.Write("auth.failed", $"Keycloak refused the sign-in: {ropc.Error} {ropc.ErrorDescription}".Trim(), "warning", userId, username, expectedSub);
                throw Refuse("Invalid username or password.");
            }

            var validation = await _validator.ValidateAsync(
                ropc.AccessToken,
                new JwtValidationParameters
                {
                    ExpectedIssuer = endpoints.ExpectedIssuer,
                    ExpectedAuthorizedParty = config.AuthClientId,
                    ExpectedType = "Bearer",
                    ExpectedSubject = expectedSub
                },
                cancellationToken).ConfigureAwait(false);

            if (!validation.IsValid)
            {
                _audit.Write("auth.token_invalid", "Keycloak token rejected: " + validation.Error, "critical", userId, username, expectedSub);
                throw Refuse("Sign-in token could not be verified.");
            }

            if (!validation.RealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal))
            {
                _audit.Write("auth.refused", $"Keycloak account lacks the '{config.JellyfinUserRole}' role.", "warning", userId, username, validation.Subject);
                throw Refuse("This Keycloak account has no Jellyfin access.");
            }

            return validation;
        }
        finally
        {
            // ROPC leaves no Keycloak session behind, whatever the outcome.
            // The logout goes to the exact endpoint/client the grant used (captured in the result).
            if (!string.IsNullOrEmpty(ropc.RefreshToken)
                && !await _tokens.LogoutAsync(ropc, $"user {username ?? "?"}, sub {expectedSub ?? "?"}", CancellationToken.None).ConfigureAwait(false))
            {
                _audit.Write("auth.logout_failed", $"Could not end the ROPC session in Keycloak (client {config.AuthClientId}); it expires on its own.", "warning", userId, username, expectedSub);
            }
        }
    }

    private void QueueSnapshotRefresh(LinkRecord link, string keycloakUsername)
    {
        if (string.Equals(link.KeycloakUsername, keycloakUsername, StringComparison.Ordinal))
        {
            return;
        }

        var userId = link.JellyfinUserId;
        _queue.TryEnqueue("refresh-link-username", ct => _links.UpdateAsync(userId, l => l.KeycloakUsername = keycloakUsername, ct));
    }

    private string? ClientIp()
    {
        try
        {
            return _services.GetService<IHttpContextAccessor>()?.HttpContext?.Connection.RemoteIpAddress?.ToString();
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }
}
