using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>Result of the media-only audit for one Keycloak user.</summary>
public sealed class GuardEvaluation
{
    /// <summary>Gets or sets the Keycloak id.</summary>
    public string Sub { get; set; } = string.Empty;

    /// <summary>Gets or sets the user, when found.</summary>
    public KeycloakUser? User { get; set; }

    /// <summary>Gets or sets a value indicating whether the user exists.</summary>
    public bool Exists { get; set; }

    /// <summary>Gets or sets a value indicating whether an outbound mutation is allowed.</summary>
    public bool Eligible { get; set; }

    /// <summary>Gets or sets every reason the account is protected.</summary>
    public List<string> Blockers { get; set; } = new();

    /// <summary>Gets or sets non-fatal notes (e.g. baseline taken from stock defaults).</summary>
    public List<string> Notes { get; set; } = new();

    /// <summary>Gets or sets the user's group paths.</summary>
    public List<string> Groups { get; set; } = new();

    /// <summary>Gets or sets effective realm roles.</summary>
    public List<string> EffectiveRealmRoles { get; set; } = new();

    /// <summary>Gets or sets effective client roles as <c>clientId/role</c>.</summary>
    public List<string> EffectiveClientRoles { get; set; } = new();

    /// <summary>Gets or sets the roles left after subtracting the baseline and the media roles.</summary>
    public List<string> RemainingRoles { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether the Jellyfin role is effective.</summary>
    public bool HasJellyfinRole { get; set; }

    /// <summary>Gets or sets a value indicating whether the Seerr role is effective.</summary>
    public bool HasSeerrRole { get; set; }

    /// <summary>Gets or sets a value indicating whether the verdict came from the Guard SPI inside Keycloak.</summary>
    public bool ServerSideVerdict { get; set; }

    /// <summary>Gets or sets a value indicating whether the audit could not be completed (fail closed, not "protected").</summary>
    public bool Indeterminate { get; set; }

    /// <summary>Gets or sets a value indicating whether the effective realm roles were read (so the Jellyfin/Seerr role flags are trustworthy).</summary>
    public bool RolesKnown { get; set; }
}

/// <summary>One Keycloak observation of a subject: the lookup and, when found, the audit derived from that same read.</summary>
public sealed class ObservedSubject
{
    /// <summary>Gets or sets the lookup.</summary>
    public KeycloakUserLookup Lookup { get; set; } = new();

    /// <summary>Gets or sets the evaluation (always set; carries blockers when not found).</summary>
    public GuardEvaluation Evaluation { get; set; } = new();
}

/// <summary>
/// The P0-6 media-only algorithm (also implemented server-side by the Guard SPI):
/// <list type="number">
/// <item>Fetch the user by exact id; refuse when disabled, federated (<c>federationLink</c>), a service account, or not in the managed group.</item>
/// <item>Refuse any group membership (subgroups included) outside <c>AllowedMediaGroups</c>.</item>
/// <item>Effective realm roles via <c>/role-mappings/realm/composite</c>.</item>
/// <item>Effective client roles across every client via <c>/role-mappings/clients/{uuid}/composite</c>.</item>
/// <item>Baseline = effective roles of <c>default-roles-{realm}</c> (cached; stock defaults when <c>view-realm</c> is missing, which can only make the check stricter).</item>
/// <item>Subtract baseline and media roles.</item>
/// <item>Eligible only when nothing remains.</item>
/// </list>
/// In Tier 1 this is a software interlock with a theoretical TOCTOU window; the Guard SPI closes it inside Keycloak.
/// </summary>
public sealed class MutationGuardEvaluator
{
    /// <summary>Stock contents of <c>default-roles-{realm}</c>, expanded (used when it cannot be read).</summary>
    public static readonly IReadOnlyList<string> StockBaseline = new[]
    {
        "realm:offline_access", "realm:uma_authorization",
        "client:account/view-profile", "client:account/manage-account", "client:account/manage-account-links"
    };

    /// <summary>Realm roles that are never media roles, whatever the baseline or allowlist says (case-insensitive).</summary>
    public static readonly IReadOnlyList<string> DeniedRealmRoles = new[] { "admin", "realm-admin", "create-realm" };

    /// <summary>Client ids whose roles are never media roles (the realm's and master's admin clients).</summary>
    public static readonly IReadOnlyList<string> DeniedClientIds = new[] { "realm-management", "master-realm" };

    private static readonly TimeSpan BaselineLifetime = TimeSpan.FromMinutes(30);

    private readonly KeycloakClientRouter _router;
    private readonly TimeProvider _time;
    private readonly ILogger<MutationGuardEvaluator> _logger;
    private readonly object _sync = new();
    private HashSet<string>? _baseline;
    private bool _baselineFromStock;
    private DateTimeOffset _baselineAt = DateTimeOffset.MinValue;

    /// <summary>Initializes a new instance of the <see cref="MutationGuardEvaluator"/> class.</summary>
    /// <param name="router">Backend router.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public MutationGuardEvaluator(KeycloakClientRouter router, TimeProvider time, ILogger<MutationGuardEvaluator> logger)
    {
        _router = router;
        _time = time;
        _logger = logger;
    }

    /// <summary>Drops the cached baseline (on <c>REALM_ROLE</c> / <c>REALM</c> events).</summary>
    public void InvalidateBaseline()
    {
        lock (_sync)
        {
            _baseline = null;
        }
    }

    /// <summary>
    /// Evaluates one user for a mutation decision. Never mutates anything. The stock client and
    /// service-account inventories are re-read (the 5-minute cache is bypassed) so a client or service
    /// account added moments ago is never missed.
    /// </summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The evaluation.</returns>
    public async Task<GuardEvaluation> EvaluateAsync(string sub, CancellationToken cancellationToken)
        => (await ObserveAsync(sub, false, cancellationToken, bypassCache: true).ConfigureAwait(false)).Evaluation;

    /// <summary>
    /// Audits a freshly staged (still disabled, password-less) stock-API user. Identical to
    /// <see cref="EvaluateAsync"/> except that the "disabled" blocker is expected and ignored.
    /// </summary>
    /// <param name="sub">The staged user's id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The blockers (empty = eligible).</returns>
    public async Task<IReadOnlyList<string>> EvaluateStagedAsync(string sub, CancellationToken cancellationToken)
    {
        var observed = await ObserveAsync(sub, true, cancellationToken, bypassCache: true).ConfigureAwait(false);
        return observed.Evaluation.Eligible ? Array.Empty<string>() : observed.Evaluation.Blockers.DefaultIfEmpty("audit failed").ToList();
    }

    /// <summary>
    /// Reads the subject once and derives both the lookup classification and the audit from that one
    /// observation, so a cycle never acts on two different reads of the same account.
    /// </summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The observation.</returns>
    public Task<ObservedSubject> EvaluateObservedAsync(string sub, CancellationToken cancellationToken)
        => ObserveAsync(sub, false, cancellationToken);

    /// <summary>Same as <see cref="EvaluateObservedAsync(string, CancellationToken)"/> against a reader fixed for the whole cycle.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="reader">The cycle's reader.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The observation.</returns>
    public Task<ObservedSubject> EvaluateObservedAsync(string sub, IKeycloakAdminClient reader, CancellationToken cancellationToken)
        => ObserveAsync(sub, false, cancellationToken, reader);

    /// <summary>Whether a role key (<c>realm:name</c> or <c>client:clientId/name</c>) is on the hard denylist.</summary>
    /// <param name="key">The role key.</param>
    /// <returns>True when denied.</returns>
    internal static bool IsDeniedRoleKey(string key)
    {
        if (key.StartsWith("realm:", StringComparison.Ordinal))
        {
            return DeniedRealmRoles.Contains(key["realm:".Length..], StringComparer.OrdinalIgnoreCase);
        }

        if (key.StartsWith("client:", StringComparison.Ordinal))
        {
            var clientRole = key["client:".Length..];
            var slash = clientRole.IndexOf('/', StringComparison.Ordinal);
            var clientId = slash < 0 ? clientRole : clientRole[..slash];
            return DeniedClientIds.Contains(clientId, StringComparer.OrdinalIgnoreCase)
                || clientId.EndsWith("-realm", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private async Task<ObservedSubject> ObserveAsync(string sub, bool allowDisabled, CancellationToken cancellationToken, IKeycloakAdminClient? fixedReader = null, bool bypassCache = false)
    {
        var config = Plugin.Config;
        var reader = fixedReader ?? await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        var lookup = await reader.LookupUserAsync(sub, cancellationToken).ConfigureAwait(false);
        var evaluation = new GuardEvaluation { Sub = sub, ServerSideVerdict = reader.EnforcesPolicyServerSide };
        var observed = new ObservedSubject { Lookup = lookup, Evaluation = evaluation };
        if (lookup.Status != KeycloakLookupStatus.Found || lookup.User is null)
        {
            if (lookup.Status == KeycloakLookupStatus.UserNotFound)
            {
                evaluation.Blockers.Add("user not found");
            }
            else if (lookup.Status == KeycloakLookupStatus.Protected)
            {
                evaluation.Exists = true;
                evaluation.Blockers.Add("SERVICE_ACCOUNT: protected service account (refused by the Guard SPI)");
            }
            else
            {
                evaluation.Indeterminate = true;
                evaluation.Blockers.Add("user lookup failed: " + (lookup.Error ?? lookup.Status.ToString()));
            }

            return observed;
        }

        evaluation.Exists = true;
        evaluation.User = lookup.User;
        if (lookup.GuardVerdict is { } verdict)
        {
            ApplyGuardVerdict(evaluation, verdict, config, allowDisabled);
            return observed;
        }

        try
        {
            await AuditStockAsync(reader, evaluation, config, allowDisabled, bypassCache, cancellationToken).ConfigureAwait(false);
        }
        catch (KeycloakApiException ex)
        {
            evaluation.Indeterminate = true;
            evaluation.Eligible = false;
            if (evaluation.RolesKnown)
            {
                evaluation.HasJellyfinRole = evaluation.EffectiveRealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
                evaluation.HasSeerrRole = evaluation.EffectiveRealmRoles.Contains(config.SeerrUserRole, StringComparer.Ordinal);
            }

            evaluation.Blockers.Add(ex.Message.StartsWith("INCOMPLETE_", StringComparison.Ordinal) ? ex.Message : "INCOMPLETE_AUDIT: " + ex.Message);
        }

        return observed;
    }

    private async Task AuditStockAsync(IKeycloakAdminClient reader, GuardEvaluation evaluation, PluginConfiguration config, bool allowDisabled, bool bypassCache, CancellationToken cancellationToken)
    {
        var sub = evaluation.Sub;
        var groups = await reader.GetUserGroupsAsync(sub, cancellationToken).ConfigureAwait(false);
        evaluation.Groups = groups.Select(g => g.EffectivePath).ToList();

        var realmRoles = await reader.GetEffectiveRealmRolesAsync(sub, cancellationToken).ConfigureAwait(false);
        evaluation.EffectiveRealmRoles = realmRoles.Select(r => r.Name).ToList();
        evaluation.RolesKnown = true;

        // A complete client audit needs view-clients: with query-clients alone Keycloak silently
        // returns only the clients the caller may view, i.e. a partial list.
        if (!await _router.BridgeHasAnyRealmManagementRoleAsync(new[] { "view-clients", "manage-clients", "realm-admin" }, cancellationToken).ConfigureAwait(false))
        {
            throw new KeycloakApiException("INCOMPLETE_CLIENT_AUDIT: the bridge service account lacks realm-management/view-clients.");
        }

        var clients = reader is StandardKeycloakAdminClient stock
            ? await stock.ListClientsAsync(bypassCache, cancellationToken).ConfigureAwait(false)
            : await reader.ListClientsAsync(cancellationToken).ConfigureAwait(false);
        if (clients.Count == 0 || !clients.Any(c => string.Equals(c.ClientId, "realm-management", StringComparison.Ordinal)))
        {
            throw new KeycloakApiException("INCOMPLETE_CLIENT_AUDIT: the client list is empty or misses realm-management.");
        }

        foreach (var client in clients)
        {
            var clientRoles = await reader.GetEffectiveClientRolesAsync(sub, client.Id, cancellationToken).ConfigureAwait(false);
            evaluation.EffectiveClientRoles.AddRange(clientRoles.Select(r => client.ClientId + "/" + r.Name));
        }

        if (reader is StandardKeycloakAdminClient standard)
        {
            var serviceAccounts = await standard.GetServiceAccountUserIdsAsync(bypassCache, cancellationToken).ConfigureAwait(false);
            if (serviceAccounts.Contains(sub) && evaluation.User is { } u && string.IsNullOrEmpty(u.ServiceAccountClientId))
            {
                u.ServiceAccountClientId = "(verified via service-account-user)";
            }
        }

        var (baseline, fromStock) = await GetBaselineAsync(reader, config, cancellationToken).ConfigureAwait(false);
        if (fromStock)
        {
            evaluation.Notes.Add("default-roles baseline taken from Keycloak's stock defaults (grant view-realm to read the realm's own)");
        }

        Decide(evaluation, config, baseline, allowDisabled);
    }

    /// <summary>
    /// The pure decision step (steps 1, 2, 6 and 7), exposed for unit tests. Expects
    /// <see cref="GuardEvaluation.User"/>, groups and effective roles to be filled in.
    /// </summary>
    /// <param name="evaluation">The evaluation to complete.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="baseline">Baseline role keys (<c>realm:name</c>, <c>client:clientId/name</c>).</param>
    /// <param name="allowDisabled">Do not block on a disabled account (staged creation only).</param>
    internal static void Decide(GuardEvaluation evaluation, PluginConfiguration config, IReadOnlySet<string> baseline, bool allowDisabled = false)
    {
        var user = evaluation.User;
        if (user is null)
        {
            evaluation.Eligible = false;
            evaluation.Blockers.Add("user not found");
            return;
        }

        if (!user.Enabled && !allowDisabled)
        {
            evaluation.Blockers.Add("account is disabled in Keycloak");
        }

        if (!string.IsNullOrEmpty(user.FederationLink))
        {
            evaluation.Blockers.Add("account is federated (" + user.FederationLink + "); a password change would leak into the external store");
        }

        if (!string.IsNullOrEmpty(user.ServiceAccountClientId))
        {
            evaluation.Blockers.Add("account is the service account of client " + user.ServiceAccountClientId);
        }
        else if (user.Username.StartsWith("service-account-", StringComparison.OrdinalIgnoreCase))
        {
            evaluation.Blockers.Add("account looks like a service account (" + user.Username + ")");
        }

        var managedPath = NormalizeGroupPath(config.ManagedGroupName);
        if (!evaluation.Groups.Contains(managedPath, StringComparer.Ordinal))
        {
            evaluation.Blockers.Add("not a member of " + managedPath);
        }

        var allowedGroups = new HashSet<string>((config.AllowedMediaGroups ?? Array.Empty<string>()).Select(NormalizeGroupPath), StringComparer.Ordinal) { managedPath };
        foreach (var group in evaluation.Groups.Where(g => !allowedGroups.Contains(g)))
        {
            evaluation.Blockers.Add("member of non-media group " + group);
        }

        var realm = config.Realm?.Trim() ?? string.Empty;
        var mediaRoles = new HashSet<string>(StringComparer.Ordinal) { config.JellyfinUserRole, config.SeerrUserRole, "default-roles-" + realm.ToLowerInvariant(), "default-roles-" + realm };
        foreach (var role in config.AllowedMediaRoles ?? Array.Empty<string>())
        {
            if (!string.IsNullOrWhiteSpace(role))
            {
                mediaRoles.Add(role.Trim());
            }
        }

        evaluation.HasJellyfinRole = evaluation.EffectiveRealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
        evaluation.HasSeerrRole = evaluation.EffectiveRealmRoles.Contains(config.SeerrUserRole, StringComparer.Ordinal);

        // The hard denylist is checked before the baseline or the media allowlist can subtract anything.
        evaluation.RemainingRoles = evaluation.EffectiveRealmRoles
            .Select(r => "realm:" + r)
            .Where(k => IsDeniedRoleKey(k) || (!mediaRoles.Contains(k["realm:".Length..]) && !baseline.Contains(k)))
            .Concat(evaluation.EffectiveClientRoles.Select(r => "client:" + r).Where(k => IsDeniedRoleKey(k) || !baseline.Contains(k)))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(r => r, StringComparer.Ordinal)
            .ToList();

        foreach (var role in evaluation.RemainingRoles)
        {
            evaluation.Blockers.Add("holds non-media role " + role);
        }

        evaluation.Eligible = evaluation.Blockers.Count == 0;
    }

    /// <summary>Normalizes a group name or path to a full path.</summary>
    /// <param name="nameOrPath">Name or path.</param>
    /// <returns>The path.</returns>
    internal static string NormalizeGroupPath(string? nameOrPath)
    {
        var value = (nameOrPath ?? string.Empty).Trim();
        return value.StartsWith('/') ? value.TrimEnd('/') : "/" + value;
    }

    private static void ApplyGuardVerdict(GuardEvaluation evaluation, GuardSpiVerdict verdict, PluginConfiguration config, bool allowDisabled)
    {
        evaluation.ServerSideVerdict = true;
        evaluation.RolesKnown = true;
        evaluation.Groups = verdict.Groups.ToList();
        evaluation.EffectiveRealmRoles = verdict.EffectiveRealmRoles.ToList();
        evaluation.EffectiveClientRoles = verdict.EffectiveClientRoles.ToList();
        evaluation.HasJellyfinRole = verdict.EffectiveRealmRoles.Contains(config.JellyfinUserRole, StringComparer.Ordinal);
        evaluation.HasSeerrRole = verdict.EffectiveRealmRoles.Contains(config.SeerrUserRole, StringComparer.Ordinal);
        evaluation.Blockers.AddRange(verdict.RefusalReasons.Where(r => !(allowDisabled && r.Contains("DISABLED", StringComparison.OrdinalIgnoreCase))));

        // Defence in depth: the plugin's own hard checks still apply to the SPI's answer.
        if (!verdict.InManagedGroup)
        {
            evaluation.Blockers.Add("not a member of " + NormalizeGroupPath(config.ManagedGroupName));
        }

        if (verdict.Federated)
        {
            evaluation.Blockers.Add("account is federated");
        }

        evaluation.RemainingRoles = evaluation.EffectiveRealmRoles.Select(r => "realm:" + r)
            .Concat(evaluation.EffectiveClientRoles.Select(r => "client:" + r))
            .Where(IsDeniedRoleKey)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        foreach (var role in evaluation.RemainingRoles)
        {
            evaluation.Blockers.Add("holds non-media role " + role);
        }

        evaluation.Blockers = evaluation.Blockers.Distinct(StringComparer.Ordinal).ToList();
        evaluation.Eligible = (verdict.Eligible || (allowDisabled && evaluation.Blockers.Count == 0)) && evaluation.Blockers.Count == 0;
    }

    private async Task<(IReadOnlySet<string> Baseline, bool FromStock)> GetBaselineAsync(IKeycloakAdminClient reader, PluginConfiguration config, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            if (_baseline is not null && _time.GetUtcNow() - _baselineAt < BaselineLifetime)
            {
                return (_baseline, _baselineFromStock);
            }
        }

        HashSet<string> baseline;
        bool fromStock;
        try
        {
            baseline = await ExpandDefaultRolesAsync(reader, config, cancellationToken).ConfigureAwait(false);
            fromStock = false;
        }
        catch (KeycloakApiException ex) when (ex.IsForbidden || ex.StatusCode == 404 || ex.StatusCode == 501)
        {
            _logger.LogDebug(ex, "KeycloakSync: cannot read default-roles; using stock baseline.");
            baseline = new HashSet<string>(StockBaseline, StringComparer.Ordinal);
            fromStock = true;
        }

        lock (_sync)
        {
            _baseline = baseline;
            _baselineFromStock = fromStock;
            _baselineAt = _time.GetUtcNow();
        }

        return (baseline, fromStock);
    }

    private static async Task<HashSet<string>> ExpandDefaultRolesAsync(IKeycloakAdminClient reader, PluginConfiguration config, CancellationToken cancellationToken)
    {
        var name = "default-roles-" + (config.Realm ?? string.Empty).Trim().ToLowerInvariant();
        var root = await reader.GetRealmRoleAsync(name, cancellationToken).ConfigureAwait(false)
            ?? throw new KeycloakApiException("default roles not found", 404, null);

        var clients = await reader.ListClientsAsync(cancellationToken).ConfigureAwait(false);
        var clientIdByUuid = clients.ToDictionary(c => c.Id, c => c.ClientId, StringComparer.Ordinal);

        var result = new HashSet<string>(StringComparer.Ordinal);
        var visited = new HashSet<string>(StringComparer.Ordinal) { root.Id };
        var queue = new Queue<KeycloakRole>();
        queue.Enqueue(root);
        while (queue.Count > 0 && visited.Count < 1000)
        {
            var role = queue.Dequeue();
            if (!role.Composite)
            {
                continue;
            }

            foreach (var child in await reader.GetRoleCompositesAsync(role.Id, cancellationToken).ConfigureAwait(false))
            {
                if (!visited.Add(child.Id))
                {
                    continue;
                }

                if (child.ClientRole && child.ContainerId is not null && clientIdByUuid.TryGetValue(child.ContainerId, out var clientId))
                {
                    result.Add("client:" + clientId + "/" + child.Name);
                }
                else if (!child.ClientRole)
                {
                    result.Add("realm:" + child.Name);
                }

                queue.Enqueue(child);
            }
        }

        // Privileged roles never become baseline, even if someone put them into default-roles.
        result.RemoveWhere(IsDeniedRoleKey);
        return result;
    }
}
