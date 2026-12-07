using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Library;

namespace Jellyfin.Plugin.KeycloakSync.Diagnostics;

/// <summary>Dry-run input.</summary>
public sealed class DryRunRequest
{
    /// <summary>Gets or sets a Keycloak username, email or id.</summary>
    public string? Keycloak { get; set; }

    /// <summary>Gets or sets a Jellyfin user id.</summary>
    public Guid? JellyfinUserId { get; set; }

    /// <summary>Gets or sets an optional password for a live Direct Grant check (counts toward brute-force on failure).</summary>
    public string? Password { get; set; }
}

/// <summary>One gate of a decision.</summary>
public sealed class DryRunGate
{
    /// <summary>Gets or sets the gate.</summary>
    public string Gate { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether it passed.</summary>
    public bool Passed { get; set; }

    /// <summary>Gets or sets the detail.</summary>
    public string Detail { get; set; } = string.Empty;
}

/// <summary>One row of the truth table.</summary>
public sealed class DryRunDecision
{
    /// <summary>Gets or sets the capability (Jellyfin Login, Seerr Access, Password Sync, Account Delete).</summary>
    public string Capability { get; set; } = string.Empty;

    /// <summary>Gets a value indicating whether every gate passed.</summary>
    public bool Allowed => Gates.Count > 0 && Gates.All(g => g.Passed);

    /// <summary>Gets or sets the gates in order.</summary>
    public List<DryRunGate> Gates { get; set; } = new();
}

/// <summary>Dry-run output.</summary>
public sealed class DryRunResult
{
    /// <summary>Gets or sets the Keycloak user.</summary>
    public KeycloakUser? KeycloakUser { get; set; }

    /// <summary>Gets or sets the Jellyfin username.</summary>
    public string? JellyfinUsername { get; set; }

    /// <summary>Gets or sets the media-only evaluation.</summary>
    public GuardEvaluation? Evaluation { get; set; }

    /// <summary>Gets or sets the decisions.</summary>
    public List<DryRunDecision> Decisions { get; set; } = new();

    /// <summary>Gets or sets errors.</summary>
    public List<string> Errors { get; set; } = new();
}

/// <summary>
/// "Test a user — zero mutations": full composite role and group inspection plus an optional live
/// Direct Grant check, rendered as an ALLOW/DENY truth table for Jellyfin Login, Seerr Access,
/// Password Sync and Account Delete, naming the gate that passed or blocked.
/// </summary>
public sealed class DryRunSimulatorService
{
    private readonly IUserManager _userManager;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly KeycloakTokenService _tokens;
    private readonly JwksJwtValidator _validator;
    private readonly OidcDiscoveryService _discovery;
    private readonly LinkStore _links;
    private readonly SeerrSyncClient _seerr;

    /// <summary>Initializes a new instance of the <see cref="DryRunSimulatorService"/> class.</summary>
    /// <param name="userManager">User manager.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="validator">JWT validator.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="links">Links.</param>
    /// <param name="seerr">Seerr client.</param>
    public DryRunSimulatorService(IUserManager userManager, KeycloakClientRouter router, MutationGuardEvaluator guard, KeycloakTokenService tokens, JwksJwtValidator validator, OidcDiscoveryService discovery, LinkStore links, SeerrSyncClient seerr)
    {
        _userManager = userManager;
        _router = router;
        _guard = guard;
        _tokens = tokens;
        _validator = validator;
        _discovery = discovery;
        _links = links;
        _seerr = seerr;
    }

    /// <summary>Runs the simulation.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The truth table.</returns>
    public async Task<DryRunResult> SimulateAsync(DryRunRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var config = Plugin.Config;
        var result = new DryRunResult();
        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);

        // Resolve both sides.
        LinkRecord? link = request.JellyfinUserId is { } id ? _links.GetByJellyfinUserId(id) : null;
        KeycloakUser? kcUser = null;
        if (link is not null)
        {
            kcUser = (await reader.LookupUserAsync(link.KeycloakSub, cancellationToken).ConfigureAwait(false)).User;
        }
        else if (!string.IsNullOrWhiteSpace(request.Keycloak))
        {
            var query = request.Keycloak.Trim();
            var lookup = await reader.LookupUserAsync(query, cancellationToken).ConfigureAwait(false);
            kcUser = lookup.User;
            if (kcUser is null)
            {
                var found = await reader.SearchUsersAsync(query, false, 5, cancellationToken).ConfigureAwait(false);
                kcUser = found.FirstOrDefault(u => string.Equals(u.Username, query, StringComparison.OrdinalIgnoreCase) || string.Equals(u.Email, query, StringComparison.OrdinalIgnoreCase))
                    ?? (found.Count == 1 ? found[0] : null);
            }

            link = kcUser is null ? null : _links.GetBySub(kcUser.Id);
        }

        if (kcUser is null)
        {
            result.Errors.Add("Keycloak user not found.");
            return result;
        }

        result.KeycloakUser = kcUser;
        User? jfUser = link is not null ? _userManager.GetUserById(link.JellyfinUserId) : (request.JellyfinUserId is { } jid ? _userManager.GetUserById(jid) : null);
        result.JellyfinUsername = jfUser?.Username;

        var evaluation = await _guard.EvaluateAsync(kcUser.Id, cancellationToken).ConfigureAwait(false);
        result.Evaluation = evaluation;

        // Optional live credential check.
        DryRunGate? liveGate = null;
        if (!string.IsNullOrEmpty(request.Password))
        {
            liveGate = await LiveCheckAsync(kcUser, request.Password, config.AuthClientId, config.JellyfinUserRole, cancellationToken).ConfigureAwait(false);
        }

        // Every gate comes from AccessGates, the same definitions the plugin enforces.
        var login = new DryRunDecision { Capability = "Jellyfin Login" };
        login.Gates.AddRange(AccessGates.LocalLogin(jfUser, link).Select(ToGate));
        login.Gates.AddRange(AccessGates.KeycloakLogin(kcUser, evaluation.HasJellyfinRole, config).Select(ToGate));
        var loginGateCount = login.Gates.Count;
        if (liveGate is not null)
        {
            login.Gates.Add(liveGate);
        }

        result.Decisions.Add(login);

        var seerr = new DryRunDecision { Capability = "Seerr Access" };
        seerr.Gates.Add(Gate("Seerr sync configured", _seerr.IsConfigured, _seerr.IsConfigured ? "ok" : "off or missing URL/API key"));
        var isAdmin = jfUser?.HasPermission(PermissionKind.IsAdministrator) == true;
        if (isAdmin)
        {
            seerr.Gates.Add(Gate(AccessGates.NotAdministratorGate, false, "Jellyfin administrators are never changed automatically by sync"));
        }

        seerr.Gates.Add(Gate("Jellyfin access", login.Gates.Take(loginGateCount).All(g => g.Passed), "requires Jellyfin login gates"));
        seerr.Gates.Add(Gate($"Has '{config.SeerrUserRole}' (effective)", evaluation.HasSeerrRole, evaluation.HasSeerrRole ? "ok" : "missing"));
        result.Decisions.Add(seerr);

        var mutator = await _router.GetMutatorAsync(cancellationToken).ConfigureAwait(false);
        var windowOpen = jfUser is not null && _links.IsInitialPasswordWindowOpen(jfUser.Id, DateTime.UtcNow);

        var pw = new DryRunDecision { Capability = "Password Sync" };
        pw.Gates.AddRange(AccessGates.PasswordSync(jfUser, link, windowOpen, mutator, evaluation).Select(ToGate));
        result.Decisions.Add(pw);

        var del = new DryRunDecision { Capability = "Account Delete" };
        del.Gates.AddRange(AccessGates.AccountDelete(jfUser, link, mutator, evaluation).Select(ToGate));
        result.Decisions.Add(del);

        return result;
    }

    private static DryRunGate Gate(string gate, bool passed, string detail) => new() { Gate = gate, Passed = passed, Detail = detail };

    private static DryRunGate ToGate(AccessGate gate) => Gate(gate.Gate, gate.Passed, gate.Detail);

    private async Task<DryRunGate> LiveCheckAsync(KeycloakUser kcUser, string password, string authClientId, string role, CancellationToken cancellationToken)
    {
        try
        {
            var endpoints = await _discovery.GetTrustedAsync(cancellationToken).ConfigureAwait(false);
            var ropc = await _tokens.PasswordGrantAsync(kcUser.Username, password, null, cancellationToken).ConfigureAwait(false);
            try
            {
                if (!ropc.Success || ropc.AccessToken is null)
                {
                    return Gate("Live Direct Grant", false, $"{ropc.Error}: \"{ropc.ErrorDescription}\"");
                }

                var validation = await _validator.ValidateAsync(ropc.AccessToken, new JwtValidationParameters { ExpectedIssuer = endpoints.ExpectedIssuer, ExpectedAuthorizedParty = authClientId, ExpectedSubject = kcUser.Id }, cancellationToken).ConfigureAwait(false);
                if (!validation.IsValid)
                {
                    return Gate("Live Direct Grant", false, "token rejected: " + validation.Error);
                }

                var hasRole = validation.RealmRoles.Contains(role, StringComparer.Ordinal);
                return Gate("Live Direct Grant", hasRole, hasRole ? "token valid, session revoked" : $"token valid but '{role}' missing from the token");
            }
            finally
            {
                await _tokens.LogoutAsync(ropc, "dry-run for " + kcUser.Username, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Gate("Live Direct Grant", false, ex.Message);
        }
    }
}
