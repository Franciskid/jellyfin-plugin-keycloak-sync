using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Diagnostics;

/// <summary>One smoke test step.</summary>
public sealed class SmokeTestStep
{
    /// <summary>Gets or sets the step.</summary>
    public string Step { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether it passed.</summary>
    public bool Passed { get; set; }

    /// <summary>Gets or sets the detail.</summary>
    public string Detail { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the step could not run. A skipped step is never a pass.</summary>
    public bool Skipped { get; set; }
}

/// <summary>Smoke test outcome.</summary>
public sealed class SmokeTestResult
{
    /// <summary>Gets or sets the disposable username.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Gets or sets the steps.</summary>
    public List<SmokeTestStep> Steps { get; set; } = new();

    /// <summary>Gets a value indicating whether every step ran and passed (a skipped step fails the run).</summary>
    public bool Passed => Steps.Count > 0 && Steps.TrueForAll(s => s.Passed && !s.Skipped);
}

/// <summary>
/// Opt-in disposable end-to-end test (needs an outbound backend): creates
/// <c>jf-kc-selftest-&lt;8hex&gt;</c>, signs in through Jellyfin's real authentication path, changes
/// the password, signs in with the new one, checks the media-only guard refuses the bridge service
/// account, then tears everything down in <c>finally</c> and verifies 0 orphan devices and a 404 in Keycloak.
/// </summary>
public sealed class SmokeTestService
{
    private readonly IUserManager _userManager;
    private readonly MediaUserProvisioningService _provisioning;
    private readonly UserMutationService _mutations;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly LinkStore _links;
    private readonly AuditLogStore _audit;
    private readonly ILogger<SmokeTestService> _logger;

    /// <summary>Initializes a new instance of the <see cref="SmokeTestService"/> class.</summary>
    /// <param name="userManager">User manager.</param>
    /// <param name="provisioning">Provisioning.</param>
    /// <param name="mutations">Mutations.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="links">Links.</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="logger">Logger.</param>
    public SmokeTestService(IUserManager userManager, MediaUserProvisioningService provisioning, UserMutationService mutations, KeycloakClientRouter router, MutationGuardEvaluator guard, LinkStore links, AuditLogStore audit, ILogger<SmokeTestService> logger)
    {
        _userManager = userManager;
        _provisioning = provisioning;
        _mutations = mutations;
        _router = router;
        _guard = guard;
        _links = links;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>Runs the smoke test.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<SmokeTestResult> RunAsync(CancellationToken cancellationToken)
    {
        var result = new SmokeTestResult { Username = "jf-kc-selftest-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4)) };
        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        if (mutator.Client is null)
        {
            result.Steps.Add(new SmokeTestStep { Step = "Outbound backend", Passed = false, Detail = mutator.Reason });
            return result;
        }

        var password = UserMutationService.GenerateRandomPassword();
        Guid? jellyfinUserId = null;
        string? sub = null;
        _audit.Write("smoke.start", "Smoke test started with " + result.Username + ".", "info", null, result.Username);
        try
        {
            var created = await _provisioning.CreateMediaUserAsync(
                new CreateMediaUserRequest
                {
                    Username = result.Username,
                    Email = result.Username + "@selftest.invalid",
                    FirstName = "KeycloakSync",
                    LastName = "SelfTest",
                    Password = password,
                    AllowPasswordSync = true
                },
                cancellationToken).ConfigureAwait(false);
            jellyfinUserId = created.JellyfinUserId;
            sub = created.KeycloakSub;
            Add(result, "Create Keycloak + Jellyfin user", created.Success, created.Success ? string.Join(" ", created.Steps) : created.Message);
            if (!created.Success || jellyfinUserId is null)
            {
                return result;
            }

            Add(result, "Sign in through Jellyfin", await TrySignInAsync(result.Username, password).ConfigureAwait(false), "AuthenticateUser via the Keycloak provider.");

            var newPassword = UserMutationService.GenerateRandomPassword();
            try
            {
                await _userManager.ChangePassword(jellyfinUserId.Value, newPassword).ConfigureAwait(false);
                Add(result, "Password change pushed to Keycloak", true, "ok");
                Add(result, "Sign in with the new password", await TrySignInAsync(result.Username, newPassword).ConfigureAwait(false), "ok");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Add(result, "Password change pushed to Keycloak", false, ex.Message);
            }

            const string GuardStep = "Guard refuses a protected account";
            try
            {
                // Prefer the bridge service account's own sub claim from its token (works even in a
                // least-privilege Tier 2 Guard SPI setup with no realm-management read roles); fall back
                // to the standard Admin API lookup when sub is absent from the token.
                var serviceAccountSub = await _router.GetBridgeSubjectAsync(cancellationToken).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(serviceAccountSub))
                {
                    var name = "service-account-" + Plugin.Config.BridgeClientId;
                    var serviceAccount = await _router.Standard.SearchUsersAsync(name, true, 2, cancellationToken).ConfigureAwait(false);
                    var match = serviceAccount.Where(u => string.Equals(u.Username, name, StringComparison.OrdinalIgnoreCase)).ToList();
                    if (match.Count == 1)
                    {
                        serviceAccountSub = match[0].Id;
                    }
                }

                if (!string.IsNullOrWhiteSpace(serviceAccountSub))
                {
                    var evaluation = await _guard.EvaluateAsync(serviceAccountSub, cancellationToken).ConfigureAwait(false);
                    var (proven, detail) = ClassifyGuardRefusal(evaluation);
                    if (proven is null)
                    {
                        Skip(result, GuardStep, detail);
                    }
                    else
                    {
                        Add(result, GuardStep, proven.Value, detail);
                    }
                }
                else
                {
                    Skip(result, GuardStep, "the bridge service account is not visible to the reader, so the refusal could not be proven");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Skip(result, GuardStep, "probe failed: " + ex.Message);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Add(result, "Unexpected error", false, ex.Message);
        }
        finally
        {
            await TeardownAsync(result, mutator.Client, jellyfinUserId, sub).ConfigureAwait(false);
            _audit.Write("smoke.end", $"Smoke test {(result.Passed ? "passed" : "FAILED")}.", result.Passed ? "info" : "warning", null, result.Username);
        }

        return result;
    }

    /// <summary>
    /// Decides whether an evaluation PROVES the guard refuses a protected account. Only a definite
    /// <c>Eligible == false</c> with at least one concrete refusal reason counts; an indeterminate audit
    /// (lookup failed, incomplete inventory) proves nothing and is reported as skipped (null).
    /// </summary>
    /// <param name="evaluation">The evaluation of the protected account.</param>
    /// <returns>True = refusal proven, false = wrongly eligible, null = not proven either way.</returns>
    internal static (bool? Proven, string Detail) ClassifyGuardRefusal(GuardEvaluation evaluation)
    {
        ArgumentNullException.ThrowIfNull(evaluation);
        if (evaluation.Eligible)
        {
            return (false, "the bridge service account was judged ELIGIBLE");
        }

        if (evaluation.Indeterminate || evaluation.Blockers.Count == 0)
        {
            return (null, "the audit was indeterminate (" + (evaluation.Blockers.Count == 0 ? "no reasons" : string.Join("; ", evaluation.Blockers)) + "), so the refusal is not proven");
        }

        return (true, string.Join("; ", evaluation.Blockers));
    }

    private static void Add(SmokeTestResult result, string step, bool passed, string detail)
        => result.Steps.Add(new SmokeTestStep { Step = step, Passed = passed, Detail = detail });

    private static void Skip(SmokeTestResult result, string step, string detail)
        => result.Steps.Add(new SmokeTestStep { Step = step, Passed = false, Skipped = true, Detail = "SKIPPED (not a pass): " + detail });

    private async Task<bool> TrySignInAsync(string username, string password)
    {
        try
        {
            var user = await _userManager.AuthenticateUser(username, password, "127.0.0.1", false).ConfigureAwait(false);
            return user is not null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "KeycloakSync: smoke sign-in failed.");
            return false;
        }
    }

    private async Task TeardownAsync(SmokeTestResult result, IKeycloakAdminClient mutator, Guid? jellyfinUserId, string? sub)
    {
        // Never leave a test account behind, whatever happened above.
        if (jellyfinUserId is { } id)
        {
            try
            {
                await _links.UpdateAsync(id, l => l.AllowKeycloakDelete = false, CancellationToken.None).ConfigureAwait(false);
                var deleted = await _mutations.DeleteAsync(id, "smoke test teardown", false, CancellationToken.None).ConfigureAwait(false);
                var orphans = _mutations.CountDevices(id);
                Add(result, "Jellyfin teardown (0 orphan devices)", deleted.Success && orphans == 0, $"{deleted.Message} {orphans} device row(s) left.");
            }
            catch (Exception ex)
            {
                Add(result, "Jellyfin teardown (0 orphan devices)", false, ex.Message);
            }
        }

        if (!string.IsNullOrEmpty(sub))
        {
            try
            {
                await mutator.DeleteUserAsync(sub, CancellationToken.None).ConfigureAwait(false);
                var reader = await _router.GetReaderAsync(CancellationToken.None).ConfigureAwait(false);
                var lookup = await reader.LookupUserAsync(sub, CancellationToken.None).ConfigureAwait(false);
                Add(result, "Keycloak teardown (404)", lookup.Status == KeycloakLookupStatus.UserNotFound, lookup.Status.ToString());
            }
            catch (Exception ex)
            {
                Add(result, "Keycloak teardown (404)", false, ex.Message);
            }
        }
    }
}
