using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Security;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>
/// An immutable connection a whole inbound cycle is bound to: the verified discovery result and the
/// configuration fingerprint it was taken under. A client bound to it never re-resolves endpoints.
/// </summary>
/// <param name="ConfigFingerprint">Fingerprint of the connection-relevant configuration.</param>
/// <param name="Endpoints">The verified discovery result (issuer matched).</param>
public sealed record KeycloakConnectionSnapshot(string ConfigFingerprint, OidcEndpoints Endpoints);

/// <summary>
/// Stock Keycloak Admin REST API client, authenticated as the <c>jellyfin-bridge</c> service account.
/// Milestone 1 only needs the read-only <c>realm-management</c> roles <c>view-users</c>,
/// <c>query-users</c>, <c>query-groups</c>, <c>query-clients</c> and <c>view-events</c> (plus optional
/// <c>view-realm</c> for diagnostics). The mutation methods only work when Keycloak grants more, and
/// the plugin only calls them through <see cref="KeycloakClientRouter.GetMutatorAsync"/>, i.e. on a
/// dedicated realm, under FGAP v2, or with an explicit interlock-only acknowledgement.
/// </summary>
public class StandardKeycloakAdminClient : IKeycloakAdminClient
{
    private static readonly TimeSpan ClientCacheLifetime = TimeSpan.FromMinutes(5);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OidcDiscoveryService _discovery;
    private readonly KeycloakTokenService _tokens;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly object _sync = new();
    private readonly KeycloakConnectionSnapshot? _bound;
    private IReadOnlyList<KeycloakClient>? _clients;
    private DateTimeOffset _clientsFetchedAt;
    private IReadOnlySet<string>? _serviceAccountIds;
    private DateTimeOffset _serviceAccountIdsFetchedAt;

    /// <summary>The most clients the audit will page through before declaring the list incomplete.</summary>
    public const int MaxAuditedClients = 10_000;

    /// <summary>Initializes a new instance of the <see cref="StandardKeycloakAdminClient"/> class.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public StandardKeycloakAdminClient(IHttpClientFactory httpClientFactory, OidcDiscoveryService discovery, KeycloakTokenService tokens, TimeProvider time, ILogger<StandardKeycloakAdminClient> logger)
        : this(httpClientFactory, discovery, tokens, time, (ILogger)logger)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="StandardKeycloakAdminClient"/> class for subclasses.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    protected StandardKeycloakAdminClient(IHttpClientFactory httpClientFactory, OidcDiscoveryService discovery, KeycloakTokenService tokens, TimeProvider time, ILogger logger)
    {
        _httpClientFactory = httpClientFactory;
        _discovery = discovery;
        _tokens = tokens;
        _time = time;
        _logger = logger;
    }

    /// <summary>Initializes a new instance of the <see cref="StandardKeycloakAdminClient"/> class bound to one connection snapshot.</summary>
    /// <param name="source">The client to copy.</param>
    /// <param name="snapshot">The snapshot every request resolves against.</param>
    protected StandardKeycloakAdminClient(StandardKeycloakAdminClient source, KeycloakConnectionSnapshot snapshot)
        : this((source ?? throw new ArgumentNullException(nameof(source)))._httpClientFactory, source._discovery, source._tokens, source._time, source._logger)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (!snapshot.Endpoints.IssuerMatches)
        {
            throw new OidcConfigurationException("Refusing to bind to an unverified discovery result (issuer mismatch).");
        }

        _bound = snapshot;
    }

    /// <summary>Gets the snapshot this client is bound to, or null when it resolves discovery per request.</summary>
    public KeycloakConnectionSnapshot? BoundSnapshot => _bound;

    /// <summary>
    /// Returns a view of this client bound to <paramref name="snapshot"/>: every request uses its
    /// endpoints, so a configuration change in the middle of a cycle cannot swap the Keycloak base URL
    /// between the discovery check and the reads. The bound view keeps its own (cycle-local) caches.
    /// </summary>
    /// <param name="snapshot">The verified connection.</param>
    /// <returns>The bound client.</returns>
    public virtual StandardKeycloakAdminClient Bind(KeycloakConnectionSnapshot snapshot) => new(this, snapshot);

    /// <inheritdoc />
    public virtual string Mode => "standard";

    /// <inheritdoc />
    public virtual bool EnforcesPolicyServerSide => false;

    /// <summary>Classifies a 404 body: only Keycloak's own "User not found" counts as a deletion.</summary>
    /// <param name="body">The response body.</param>
    /// <returns>The status.</returns>
    public static KeycloakLookupStatus ClassifyNotFound(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return KeycloakLookupStatus.OtherNotFound;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            foreach (var name in new[] { "error", "errorMessage", "error_description" })
            {
                if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String)
                {
                    var text = p.GetString() ?? string.Empty;
                    if (text.Contains("Realm not found", StringComparison.OrdinalIgnoreCase))
                    {
                        return KeycloakLookupStatus.OtherNotFound;
                    }

                    if (text.Trim().TrimEnd('.').Equals("User not found", StringComparison.OrdinalIgnoreCase))
                    {
                        return KeycloakLookupStatus.UserNotFound;
                    }
                }
            }
        }
        catch (JsonException)
        {
            return KeycloakLookupStatus.OtherNotFound;
        }

        return KeycloakLookupStatus.OtherNotFound;
    }

    /// <inheritdoc />
    public virtual async Task<KeycloakUserLookup> LookupUserAsync(string sub, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sub))
        {
            return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, Error = "empty sub" };
        }

        var (status, body) = await SendAsync(HttpMethod.Get, "users/" + Seg(sub), null, cancellationToken).ConfigureAwait(false);
        var code = (int)status;
        if (status == HttpStatusCode.OK)
        {
            KeycloakUser? user;
            try
            {
                user = JsonSerializer.Deserialize<KeycloakUser>(body, HttpHelpers.Json);
            }
            catch (JsonException ex)
            {
                return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, HttpStatus = code, RawBody = HttpHelpers.Truncate(body), Error = "malformed user: " + ex.Message };
            }

            // Never report Found without a user, and fail closed when Keycloak answers for another id.
            if (user is null || !string.Equals(user.Id, sub, StringComparison.Ordinal))
            {
                return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, HttpStatus = code, Error = $"requested '{sub}' but Keycloak returned '{user?.Id ?? "(nothing)"}'" };
            }

            return new KeycloakUserLookup { Status = KeycloakLookupStatus.Found, HttpStatus = code, User = user, RawBody = null };
        }

        if (status == HttpStatusCode.NotFound)
        {
            return new KeycloakUserLookup { Status = ClassifyNotFound(body), HttpStatus = code, RawBody = HttpHelpers.Truncate(body) };
        }

        return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, HttpStatus = code, RawBody = HttpHelpers.Truncate(body), Error = $"HTTP {code}" };
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakUser>> SearchUsersAsync(string query, bool exact, int max, CancellationToken cancellationToken)
    {
        max = Math.Clamp(max, 1, 100);
        var path = exact
            ? $"users?username={Q(query)}&exact=true&briefRepresentation=false&max={max}"
            : $"users?search={Q(query)}&briefRepresentation=false&max={max}";
        return await GetJsonAsync<List<KeycloakUser>>(path, cancellationToken).ConfigureAwait(false) ?? new List<KeycloakUser>();
    }

    /// <inheritdoc />
    public virtual async Task<KeycloakGroup?> FindGroupAsync(string name, CancellationToken cancellationToken)
    {
        var groups = await GetJsonAsync<List<KeycloakGroup>>($"groups?search={Q(name)}&exact=true&briefRepresentation=true&max=50", cancellationToken).ConfigureAwait(false)
            ?? new List<KeycloakGroup>();
        return groups.FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.Ordinal) && string.Equals(g.EffectivePath, "/" + name, StringComparison.Ordinal));
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakUser>> GetGroupMembersAsync(string groupId, CancellationToken cancellationToken)
    {
        var all = new List<KeycloakUser>();
        const int PageSize = 100;
        for (var first = 0; ; first += PageSize)
        {
            var page = await GetJsonAsync<List<KeycloakUser>>($"groups/{Seg(groupId)}/members?first={first}&max={PageSize}&briefRepresentation=false", cancellationToken).ConfigureAwait(false)
                ?? new List<KeycloakUser>();
            all.AddRange(page);
            if (page.Count < PageSize || first > 100_000)
            {
                break;
            }
        }

        return all;
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakGroup>> GetUserGroupsAsync(string sub, CancellationToken cancellationToken)
    {
        var all = new List<KeycloakGroup>();
        const int PageSize = 100;
        for (var first = 0; ; first += PageSize)
        {
            if (first >= 100_000)
            {
                throw new KeycloakApiException("INCOMPLETE_GROUP_AUDIT: user group listing did not terminate.");
            }

            var page = await GetJsonAsync<List<KeycloakGroup>>($"users/{Seg(sub)}/groups?briefRepresentation=false&first={first}&max={PageSize}", cancellationToken).ConfigureAwait(false)
                ?? new List<KeycloakGroup>();
            all.AddRange(page);
            if (page.Count < PageSize)
            {
                return all;
            }
        }
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakRole>> GetEffectiveRealmRolesAsync(string sub, CancellationToken cancellationToken)
        => await GetJsonAsync<List<KeycloakRole>>($"users/{Seg(sub)}/role-mappings/realm/composite", cancellationToken).ConfigureAwait(false)
            ?? new List<KeycloakRole>();

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakRole>> GetEffectiveClientRolesAsync(string sub, string clientUuid, CancellationToken cancellationToken)
        => await GetJsonAsync<List<KeycloakRole>>($"users/{Seg(sub)}/role-mappings/clients/{Seg(clientUuid)}/composite", cancellationToken).ConfigureAwait(false)
            ?? new List<KeycloakRole>();

    /// <inheritdoc />
    public virtual Task<IReadOnlyList<KeycloakClient>> ListClientsAsync(CancellationToken cancellationToken)
        => ListClientsAsync(false, cancellationToken);

    /// <summary>Lists every client of the realm, optionally bypassing the 5-minute cache (mutation eligibility audits).</summary>
    /// <param name="bypassCache">Re-read from Keycloak even when a cached list is fresh.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The clients.</returns>
    public virtual async Task<IReadOnlyList<KeycloakClient>> ListClientsAsync(bool bypassCache, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            if (!bypassCache && _clients is not null && _time.GetUtcNow() - _clientsFetchedAt < ClientCacheLifetime)
            {
                return _clients;
            }
        }

        var all = new List<KeycloakClient>();
        const int PageSize = 100;
        for (var first = 0; ; first += PageSize)
        {
            if (first >= MaxAuditedClients)
            {
                // Never hand a capped list to the audit: a client past the cap could carry a privileged role.
                throw new KeycloakApiException($"INCOMPLETE_CLIENT_AUDIT: the realm has more than {MaxAuditedClients} clients.");
            }

            var page = await GetJsonAsync<List<KeycloakClient>>($"clients?first={first}&max={PageSize}", cancellationToken).ConfigureAwait(false)
                ?? new List<KeycloakClient>();
            all.AddRange(page);
            if (page.Count < PageSize)
            {
                break;
            }
        }

        lock (_sync)
        {
            _clients = all;
            _clientsFetchedAt = _time.GetUtcNow();
        }

        return all;
    }

    /// <summary>
    /// Gets the ids of every service-account user of the realm, positively verified through
    /// <c>/clients/{uuid}/service-account-user</c> for each client that has (or may have) a service account.
    /// Throws when any client cannot be checked.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The ids.</returns>
    public Task<IReadOnlySet<string>> GetServiceAccountUserIdsAsync(CancellationToken cancellationToken)
        => GetServiceAccountUserIdsAsync(false, cancellationToken);

    /// <summary>Same as <see cref="GetServiceAccountUserIdsAsync(CancellationToken)"/>, optionally bypassing the client and service-account caches.</summary>
    /// <param name="bypassCache">Re-read from Keycloak (mutation eligibility audits).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The ids.</returns>
    public virtual async Task<IReadOnlySet<string>> GetServiceAccountUserIdsAsync(bool bypassCache, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            if (!bypassCache && _serviceAccountIds is not null && _time.GetUtcNow() - _serviceAccountIdsFetchedAt < ClientCacheLifetime)
            {
                return _serviceAccountIds;
            }
        }

        var clients = await ListClientsAsync(bypassCache, cancellationToken).ConfigureAwait(false);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var client in clients.Where(c => c.ServiceAccountsEnabled != false))
        {
            var (status, body) = await SendAsync(HttpMethod.Get, $"clients/{Seg(client.Id)}/service-account-user", null, cancellationToken).ConfigureAwait(false);
            var code = (int)status;
            if (code == 200)
            {
                var user = JsonSerializer.Deserialize<KeycloakUser>(body, HttpHelpers.Json);
                if (string.IsNullOrEmpty(user?.Id))
                {
                    throw new KeycloakApiException($"INCOMPLETE_CLIENT_AUDIT: service-account-user of '{client.ClientId}' has no id.", code, body);
                }

                ids.Add(user.Id);
            }
            else if (client.ServiceAccountsEnabled == true || (code != 400 && code != 404))
            {
                // A client that says it has a service account must expose it; anything else unexpected is a gap.
                throw new KeycloakApiException($"INCOMPLETE_CLIENT_AUDIT: cannot read the service account of '{client.ClientId}' (HTTP {code}).", code, body);
            }
        }

        lock (_sync)
        {
            _serviceAccountIds = ids;
            _serviceAccountIdsFetchedAt = _time.GetUtcNow();
        }

        return ids;
    }

    /// <summary>Drops the cached client list (after a structural Admin Event).</summary>
    public void InvalidateClientCache()
    {
        lock (_sync)
        {
            _clients = null;
            _serviceAccountIds = null;
        }
    }

    /// <summary>
    /// Probes real, lightweight reads (<c>GET /users?max=1</c>, <c>/groups?max=1</c>, <c>/clients?max=1</c>)
    /// so read permission is proven by Keycloak rather than inferred from token role claims.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>One line per failed read (empty = every read succeeded).</returns>
    public async Task<IReadOnlyList<string>> ProbeReadEndpointsAsync(CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        foreach (var path in new[] { "users?max=1&briefRepresentation=true", "groups?max=1&briefRepresentation=true", "clients?max=1" })
        {
            var name = path.Split('?')[0];
            try
            {
                var (status, _) = await SendAsync(HttpMethod.Get, path, null, cancellationToken).ConfigureAwait(false);
                var code = (int)status;
                if (code < 200 || code > 299)
                {
                    failures.Add($"GET /{name} returned HTTP {code}");
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or KeycloakApiException or OidcConfigurationException or InvalidOperationException
                || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                failures.Add($"GET /{name} failed: {ex.Message}");
            }
        }

        return failures;
    }

    /// <summary>
    /// Counts the users of the realm (<c>GET /users/count</c>). Keycloak already excludes service-account
    /// users from this count, so callers must NOT subtract them again.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The count.</returns>
    public virtual async Task<int> GetUserCountAsync(CancellationToken cancellationToken)
        => await GetJsonAsync<int>("users/count", cancellationToken).ConfigureAwait(false);

    /// <inheritdoc />
    public virtual async Task<KeycloakRole?> GetRealmRoleAsync(string name, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Get, "roles/" + Seg(name), null, cancellationToken).ConfigureAwait(false);
        if (status == HttpStatusCode.NotFound)
        {
            return null;
        }

        EnsureSuccess(status, body, "roles/" + name);
        return JsonSerializer.Deserialize<KeycloakRole>(body, HttpHelpers.Json);
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakRole>> GetRoleCompositesAsync(string roleId, CancellationToken cancellationToken)
        => await GetJsonAsync<List<KeycloakRole>>($"roles-by-id/{Seg(roleId)}/composites", cancellationToken).ConfigureAwait(false)
            ?? new List<KeycloakRole>();

    /// <inheritdoc />
    public virtual async Task<KeycloakRealm> GetRealmAsync(CancellationToken cancellationToken)
        => await GetJsonAsync<KeycloakRealm>(string.Empty, cancellationToken).ConfigureAwait(false) ?? new KeycloakRealm();

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakRequiredAction>> GetRequiredActionsAsync(CancellationToken cancellationToken)
        => await GetJsonAsync<List<KeycloakRequiredAction>>("authentication/required-actions", cancellationToken).ConfigureAwait(false)
            ?? new List<KeycloakRequiredAction>();

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<KeycloakAdminEvent>> GetAdminEventsAsync(long dateFromEpochMs, int first, int max, IReadOnlyList<string> resourceTypes, CancellationToken cancellationToken)
    {
        var builder = new StringBuilder("admin-events?direction=asc");
        builder.Append("&dateFrom=").Append(Math.Max(0, dateFromEpochMs).ToString(CultureInfo.InvariantCulture));
        builder.Append("&first=").Append(first.ToString(CultureInfo.InvariantCulture));
        builder.Append("&max=").Append(max.ToString(CultureInfo.InvariantCulture));
        foreach (var type in resourceTypes)
        {
            builder.Append("&resourceTypes=").Append(Q(type));
        }

        var events = await GetJsonAsync<List<KeycloakAdminEvent>>(builder.ToString(), cancellationToken).ConfigureAwait(false) ?? new List<KeycloakAdminEvent>();

        // Older Keycloak versions ignore direction=asc; sort defensively so the high-water mark only moves forward.
        return events.OrderBy(e => e.Time).ToList();
    }

    /// <inheritdoc />
    public virtual async Task<KeycloakCreateResult> CreateMediaUserAsync(CreateKeycloakUserRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.SendUpdatePasswordEmail)
        {
            throw new NotSupportedException("Update-password emails are only offered by the Guard SPI backend.");
        }

        if (request.PasswordHash is not null)
        {
            throw new NotSupportedException("Importing existing Jellyfin password hashes is only offered by the Guard SPI backend.");
        }

        if (request.StagedEligibilityAudit is null)
        {
            // Fail closed: the stock API has no server-side policy, so the staged audit is mandatory.
            throw new InvalidOperationException("The stock Admin API create path requires a staged eligibility audit.");
        }

        var config = Plugin.Config;

        // Stage: disabled, no credentials, no emailVerified, no required actions. Nothing can sign in
        // with it until the roles/group are mapped and the media-only audit passes.
        var representation = new Dictionary<string, object?>
        {
            ["username"] = request.Username,
            ["email"] = string.IsNullOrWhiteSpace(request.Email) ? null : request.Email.Trim(),
            ["firstName"] = request.FirstName,
            ["lastName"] = request.LastName,
            ["enabled"] = false,
            ["requiredActions"] = Array.Empty<string>(),
            ["groups"] = new[] { "/" + config.ManagedGroupName }
        };

        var (status, body, location) = await SendWithLocationAsync(HttpMethod.Post, "users", representation, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.Created)
        {
            throw new KeycloakApiException($"Creating Keycloak user '{request.Username}' failed with HTTP {(int)status}: {HttpHelpers.Truncate(body, 200)}", (int)status, body);
        }

        var id = location is null
            ? null
            : (location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString).TrimEnd('/').Split('/').LastOrDefault();
        if (string.IsNullOrEmpty(id))
        {
            var found = await SearchUsersAsync(request.Username, true, 2, cancellationToken).ConfigureAwait(false);
            var exact = found.Where(u => string.Equals(u.Username, request.Username, StringComparison.OrdinalIgnoreCase)).ToList();
            id = exact.Count == 1 ? exact[0].Id : throw new KeycloakApiException("Keycloak created the user but did not return its id.");
        }

        try
        {
            if (request.RealmRoles.Count > 0)
            {
                var available = await GetJsonAsync<List<KeycloakRole>>($"users/{Seg(id)}/role-mappings/realm/available", cancellationToken).ConfigureAwait(false) ?? new List<KeycloakRole>();
                var toMap = available.Where(r => request.RealmRoles.Contains(r.Name, StringComparer.Ordinal)).ToList();
                var missing = request.RealmRoles.Except(toMap.Select(r => r.Name), StringComparer.Ordinal).ToList();
                if (missing.Count > 0)
                {
                    throw new KeycloakApiException($"Roles {string.Join(", ", missing)} cannot be mapped onto '{request.Username}'.");
                }

                var (mapStatus, mapBody) = await SendAsync(HttpMethod.Post, $"users/{Seg(id)}/role-mappings/realm", toMap.Select(r => new { id = r.Id, name = r.Name }).ToList(), cancellationToken).ConfigureAwait(false);
                EnsureSuccess(mapStatus, mapBody, "role mapping");
            }

            var blockers = await request.StagedEligibilityAudit(id, cancellationToken).ConfigureAwait(false);
            if (blockers.Count > 0)
            {
                throw new KeycloakApiException("The staged user failed the media-only audit: " + string.Join("; ", blockers), 403, null);
            }

            var passwordSetup = "none";
            if (!string.IsNullOrEmpty(request.Password))
            {
                await SetPasswordAsync(id, request.Password, cancellationToken).ConfigureAwait(false);
                passwordSetup = "password_set";
            }

            var (enableStatus, enableBody) = await SendAsync(HttpMethod.Put, $"users/{Seg(id)}", new Dictionary<string, object> { ["enabled"] = true }, cancellationToken).ConfigureAwait(false);
            EnsureSuccess(enableStatus, enableBody, "enable staged user");
            return new KeycloakCreateResult { Sub = id, PasswordSetup = passwordSetup };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "KeycloakSync: staged Keycloak user {User} failed a post-create step; deleting it.", request.Username);
            try
            {
                var (delStatus, delBody) = await SendAsync(HttpMethod.Delete, $"users/{Seg(id)}", null, CancellationToken.None).ConfigureAwait(false);
                if (delStatus != HttpStatusCode.NoContent && !(delStatus == HttpStatusCode.NotFound && ClassifyNotFound(delBody) == KeycloakLookupStatus.UserNotFound))
                {
                    _logger.LogError("KeycloakSync: could not delete staged (disabled) user {User} {Sub}: HTTP {Status}. Remove it manually.", request.Username, id, (int)delStatus);
                }
            }
            catch (Exception cleanup) when (cleanup is HttpRequestException or KeycloakApiException or OperationCanceledException or OidcConfigurationException)
            {
                _logger.LogError(cleanup, "KeycloakSync: could not delete staged (disabled) user {User} {Sub}. Remove it manually.", request.Username, id);
            }

            throw;
        }
    }

    /// <inheritdoc />
    public virtual async Task SetPasswordAsync(string sub, string password, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Put, $"users/{Seg(sub)}/reset-password", new { type = "password", value = password, temporary = false }, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(status, body, "reset-password");
    }

    /// <inheritdoc />
    public virtual async Task DeleteUserAsync(string sub, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Delete, $"users/{Seg(sub)}", null, cancellationToken).ConfigureAwait(false);
        if (status == HttpStatusCode.NotFound && ClassifyNotFound(body) == KeycloakLookupStatus.UserNotFound)
        {
            return;
        }

        EnsureSuccess(status, body, "delete user");
    }

    /// <inheritdoc />
    public virtual Task<GuardSpiVerdict> UpdateMediaRolesAsync(string sub, IReadOnlyList<string> grant, IReadOnlyList<string> revoke, CancellationToken cancellationToken)
        => throw new NotSupportedException("Managing media roles directly is only offered by the Guard SPI backend.");

    /// <summary>Escapes a path segment.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The escaped segment.</returns>
    protected static string Seg(string value) => Uri.EscapeDataString(value ?? string.Empty);

    /// <summary>Escapes a query value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The escaped value.</returns>
    protected static string Q(string value) => Uri.EscapeDataString(value ?? string.Empty);

    /// <summary>Throws for a non-2xx status.</summary>
    /// <param name="status">Status.</param>
    /// <param name="body">Body.</param>
    /// <param name="what">What was requested.</param>
    protected static void EnsureSuccess(HttpStatusCode status, string body, string what)
    {
        var code = (int)status;
        if (code < 200 || code > 299)
        {
            var hint = code == 403 ? " (the jellyfin-bridge service account lacks the needed realm-management role)" : string.Empty;
            throw new KeycloakApiException($"Keycloak {what} returned HTTP {code}{hint}: {HttpHelpers.Truncate(body, 200)}", code, body);
        }
    }

    /// <summary>Gets the base URL relative paths resolve against.</summary>
    /// <param name="endpoints">Discovery result.</param>
    /// <returns>The base URL, without trailing slash.</returns>
    protected virtual string BaseUrl(OidcEndpoints endpoints) => endpoints.AdminRealmBaseUrl;

    /// <summary>GETs JSON and deserializes it.</summary>
    /// <typeparam name="T">The type.</typeparam>
    /// <param name="relative">Relative path.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The value.</returns>
    protected async Task<T?> GetJsonAsync<T>(string relative, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Get, relative, null, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(status, body, relative.Split('?')[0]);
        return string.IsNullOrWhiteSpace(body) ? default : JsonSerializer.Deserialize<T>(body, HttpHelpers.Json);
    }

    /// <summary>Sends an authenticated request.</summary>
    /// <param name="method">Method.</param>
    /// <param name="relative">Relative path.</param>
    /// <param name="payload">JSON payload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Status and body.</returns>
    protected async Task<(HttpStatusCode Status, string Body)> SendAsync(HttpMethod method, string relative, object? payload, CancellationToken cancellationToken)
    {
        var (status, body, _) = await SendWithLocationAsync(method, relative, payload, cancellationToken).ConfigureAwait(false);
        return (status, body);
    }

    /// <summary>Sends an authenticated request and returns the Location header too.</summary>
    /// <param name="method">Method.</param>
    /// <param name="relative">Relative path.</param>
    /// <param name="payload">JSON payload.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Status, body and location.</returns>
    protected async Task<(HttpStatusCode Status, string Body, Uri? Location)> SendWithLocationAsync(HttpMethod method, string relative, object? payload, CancellationToken cancellationToken)
    {
        var endpoints = _bound?.Endpoints ?? await _discovery.GetTrustedAsync(cancellationToken).ConfigureAwait(false);
        var token = await _tokens.GetBridgeAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        var url = BaseUrl(endpoints) + (string.IsNullOrEmpty(relative) ? string.Empty : (relative.StartsWith('?') ? relative : "/" + relative));

        using var cts = HttpHelpers.WithTimeout(cancellationToken);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (payload is not null)
        {
            request.Content = JsonContent.Create(payload, payload.GetType(), options: HttpHelpers.Json);
        }

        using var response = await client.SendAsync(request, cts.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            // Token revoked or rotated: drop it so the next call fetches a fresh one.
            _tokens.Invalidate();
        }

        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        return (response.StatusCode, body, response.Headers.Location);
    }
}
