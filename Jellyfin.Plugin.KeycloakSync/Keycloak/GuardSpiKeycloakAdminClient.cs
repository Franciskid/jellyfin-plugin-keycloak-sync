using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Security;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>
/// Tier 2 backend: the optional <c>keycloak-media-bridge.jar</c> Guard SPI, reached at
/// <c>{internal}/realms/{realm}/media-bridge</c> with the bridge service-account token. The SPI
/// enforces the media-only policy (managed group + no non-media effective role or group) inside
/// Keycloak, atomically, on every create, password reset and delete.
/// <para>Wire contract (every response is mapped through a dedicated DTO and validated; anything
/// else is a protocol error, never a silent default):</para>
/// <list type="bullet">
/// <item><c>GET /health</c> → <see cref="GuardSpiHealthWire"/>. 404 = SPI absent, 401/403 = token refused, 5xx = unhealthy.</item>
/// <item><c>GET /users?first=&amp;max=</c> → <see cref="GuardSpiUserPageWire"/> of managed-group members (default 100, cap 500); 412 when the managed group is missing. Current SPI builds add <c>rawCount</c>/<c>hasMore</c>, so a slice made only of filtered service accounts (<c>count == 0</c>, <c>hasMore == true</c>) does not end paging.</item>
/// <item><c>GET /users?sub=|username=|email=</c> → the same envelope with 0 or 1 user (precedence sub &gt; username &gt; email).</item>
/// <item><c>GET /users/{sub}</c> → flat <see cref="GuardSpiUserWire"/>; 404 <c>{"error":"User not found"}</c>; 403 <c>{"reason":"SERVICE_ACCOUNT"}</c> for a service account (<see cref="KeycloakLookupStatus.Protected"/>, never a deletion).</item>
/// <item><c>POST /users</c> → exactly 201 + flat user + <c>passwordSetup</c> (+ <c>Location</c>); 400/403/409/412/500 carry structured errors. A transport or parse failure after the request was sent is surfaced as <see cref="GuardSpiCreateOutcomeUnknownException"/>: the user may exist, so callers recover by an exact lookup (<see cref="LookupByAsync"/>) instead of retrying blindly.</item>
/// <item><c>PUT /users/{sub}/password</c>, <c>DELETE /users/{sub}</c> → exactly 204.</item>
/// </list>
/// </summary>
public sealed class GuardSpiKeycloakAdminClient : StandardKeycloakAdminClient
{
    /// <summary>The SPI's default page size.</summary>
    public const int DefaultPageSize = 100;

    /// <summary>The SPI's maximum page size.</summary>
    public const int MaxPageSize = 500;

    private const int MaxPages = 400;

    private readonly ILogger<GuardSpiKeycloakAdminClient> _logger;

    /// <summary>Initializes a new instance of the <see cref="GuardSpiKeycloakAdminClient"/> class.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public GuardSpiKeycloakAdminClient(IHttpClientFactory httpClientFactory, OidcDiscoveryService discovery, KeycloakTokenService tokens, TimeProvider time, ILogger<GuardSpiKeycloakAdminClient> logger)
        : base(httpClientFactory, discovery, tokens, time, logger)
    {
        _logger = logger;
    }

    private GuardSpiKeycloakAdminClient(GuardSpiKeycloakAdminClient source, KeycloakConnectionSnapshot snapshot)
        : base(source, snapshot)
    {
        _logger = source._logger;
    }

    /// <inheritdoc />
    public override StandardKeycloakAdminClient Bind(KeycloakConnectionSnapshot snapshot) => new GuardSpiKeycloakAdminClient(this, snapshot);

    /// <inheritdoc />
    public override string Mode => "guard-spi";

    /// <inheritdoc />
    public override bool EnforcesPolicyServerSide => true;

    /// <summary>Probes <c>GET /media-bridge/health</c> and classifies the answer.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The probe result (never null).</returns>
    public async Task<GuardSpiProbeResult> ProbeHealthAsync(CancellationToken cancellationToken)
    {
        HttpStatusCode status;
        string body;
        try
        {
            (status, body) = await SendAsync(HttpMethod.Get, "health", null, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or KeycloakApiException or OperationCanceledException or OidcConfigurationException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "KeycloakSync: Guard SPI health probe failed.");
            return new GuardSpiProbeResult { Status = GuardSpiProbeStatus.Unreachable, Detail = ex.Message };
        }

        var code = (int)status;
        switch (code)
        {
            case 200:
                try
                {
                    var health = GuardSpiHealth.FromWire(JsonSerializer.Deserialize<GuardSpiHealthWire>(body, HttpHelpers.Json));
                    if (!string.Equals(health.Status, "ok", StringComparison.Ordinal))
                    {
                        return new GuardSpiProbeResult { Status = GuardSpiProbeStatus.Unhealthy, HttpStatus = code, Detail = $"Guard SPI reports status '{health.Status}'." };
                    }

                    return new GuardSpiProbeResult
                    {
                        Status = GuardSpiProbeStatus.Healthy,
                        HttpStatus = code,
                        Health = health,
                        PolicyMismatches = health.PolicyMismatches(Plugin.Config),
                        Detail = $"Guard SPI {health.Version} healthy."
                    };
                }
                catch (Exception ex) when (ex is JsonException or KeycloakApiException)
                {
                    return new GuardSpiProbeResult { Status = GuardSpiProbeStatus.Unhealthy, HttpStatus = code, Detail = "Malformed health document: " + ex.Message };
                }

            case 404:
                var notFound = TryParseError(body);
                return new GuardSpiProbeResult
                {
                    Status = GuardSpiProbeStatus.Absent,
                    HttpStatus = code,
                    Detail = string.Equals(notFound?.Error, "Realm not found", StringComparison.OrdinalIgnoreCase)
                        ? "Realm not found."
                        : "The Guard SPI is not installed (HTTP 404)."
                };
            case 401:
            case 403:
                return new GuardSpiProbeResult
                {
                    Status = GuardSpiProbeStatus.Unauthorized,
                    HttpStatus = code,
                    Detail = $"The Guard SPI refused the bridge token (HTTP {code}): {TryParseError(body)?.Describe() ?? HttpHelpers.Truncate(body, 200)}"
                };
            default:
                return new GuardSpiProbeResult
                {
                    Status = GuardSpiProbeStatus.Unhealthy,
                    HttpStatus = code,
                    Detail = $"Guard SPI health returned HTTP {code}: {TryParseError(body)?.Describe() ?? HttpHelpers.Truncate(body, 200)}"
                };
        }
    }

    /// <summary>Gets the SPI's verdict for one user, or null when the SPI says <c>User not found</c>.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The verdict, or null on a definitive user 404.</returns>
    public async Task<GuardSpiVerdict?> GetVerdictAsync(string sub, CancellationToken cancellationToken)
    {
        var lookup = await LookupUserAsync(sub, cancellationToken).ConfigureAwait(false);
        return lookup.Status switch
        {
            KeycloakLookupStatus.Found => lookup.GuardVerdict!,
            KeycloakLookupStatus.UserNotFound => null,
            KeycloakLookupStatus.Protected => throw new KeycloakApiException("Guard SPI: protected service account (SERVICE_ACCOUNT)", 403, lookup.RawBody),
            _ => throw new KeycloakApiException("Guard SPI user lookup failed: " + (lookup.Error ?? lookup.Status.ToString()), lookup.HttpStatus, lookup.RawBody)
        };
    }

    /// <inheritdoc />
    public override async Task<KeycloakUserLookup> LookupUserAsync(string sub, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sub))
        {
            return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, Error = "empty sub" };
        }

        var (status, body) = await SendAsync(HttpMethod.Get, "users/" + Seg(sub), null, cancellationToken).ConfigureAwait(false);
        var code = (int)status;
        if (code == 200)
        {
            GuardSpiVerdict verdict;
            try
            {
                verdict = GuardSpiVerdict.FromWire(JsonSerializer.Deserialize<GuardSpiUserWire>(body, HttpHelpers.Json));
            }
            catch (Exception ex) when (ex is JsonException or KeycloakApiException)
            {
                return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, HttpStatus = code, RawBody = HttpHelpers.Truncate(body), Error = "protocol error: " + ex.Message };
            }

            if (!string.Equals(verdict.User.Id, sub, StringComparison.Ordinal))
            {
                return new KeycloakUserLookup { Status = KeycloakLookupStatus.Error, HttpStatus = code, Error = $"protocol error: requested sub '{sub}' but the Guard SPI returned '{verdict.User.Id}'" };
            }

            return new KeycloakUserLookup { Status = KeycloakLookupStatus.Found, HttpStatus = code, User = verdict.User, GuardVerdict = verdict };
        }

        var error = TryParseError(body);
        if (code == 404)
        {
            return new KeycloakUserLookup
            {
                Status = error?.IsUserNotFound == true ? KeycloakLookupStatus.UserNotFound : KeycloakLookupStatus.OtherNotFound,
                HttpStatus = code,
                RawBody = HttpHelpers.Truncate(body)
            };
        }

        if (code == 403 && error?.IsServiceAccount == true)
        {
            // The user exists and is a service account: protected, never "deleted".
            return new KeycloakUserLookup
            {
                Status = KeycloakLookupStatus.Protected,
                HttpStatus = code,
                RawBody = HttpHelpers.Truncate(body),
                Error = "protected service account (SERVICE_ACCOUNT)"
            };
        }

        return new KeycloakUserLookup
        {
            Status = KeycloakLookupStatus.Error,
            HttpStatus = code,
            RawBody = HttpHelpers.Truncate(body),
            Error = $"HTTP {code}: {error?.Describe() ?? HttpHelpers.Truncate(body, 200)}"
        };
    }

    /// <summary>
    /// Exact lookup by username or email (the SPI has no fuzzy search). A query containing <c>@</c> is
    /// looked up as an email, anything else as a username. <paramref name="exact"/> is ignored: every Guard lookup is exact.
    /// </summary>
    /// <inheritdoc />
    public override async Task<IReadOnlyList<KeycloakUser>> SearchUsersAsync(string query, bool exact, int max, CancellationToken cancellationToken)
    {
        var value = (query ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            return Array.Empty<KeycloakUser>();
        }

        var field = value.Contains('@', StringComparison.Ordinal) ? "email" : "username";
        var found = await LookupByAsync(field, value, cancellationToken).ConfigureAwait(false);
        return found is null ? Array.Empty<KeycloakUser>() : new[] { found.User };
    }

    /// <summary>Exact lookup through <c>GET /users?{field}=</c>.</summary>
    /// <param name="field"><c>sub</c>, <c>username</c> or <c>email</c>.</param>
    /// <param name="value">The value.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The verdict or null.</returns>
    public async Task<GuardSpiVerdict?> LookupByAsync(string field, string value, CancellationToken cancellationToken)
    {
        if (field is not ("sub" or "username" or "email"))
        {
            throw new ArgumentException("field must be sub, username or email", nameof(field));
        }

        var page = await GetUsersPageAsync($"users?{field}={Q(value)}", cancellationToken).ConfigureAwait(false);
        if (page.First != 0 || page.Max != 1 || page.Users.Count > 1)
        {
            throw GuardSpiProtocol.Error($"lookup envelope must be first=0,max=1 with at most one user (got first={page.First}, max={page.Max}, count={page.Users.Count})");
        }

        var user = page.Users.FirstOrDefault();
        if (user is not null && field == "sub" && !string.Equals(user.User.Id, value, StringComparison.Ordinal))
        {
            throw GuardSpiProtocol.Error($"lookup by sub '{value}' returned '{user.User.Id}'");
        }

        return user;
    }

    /// <summary>Lists one page of managed-group members (<c>GET /users?first=&amp;max=</c>).</summary>
    /// <param name="first">Offset.</param>
    /// <param name="max">Page size (1..500).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The page.</returns>
    public async Task<GuardSpiUserPage> ListManagedMembersPageAsync(int first, int max, CancellationToken cancellationToken)
    {
        first = Math.Max(0, first);
        max = Math.Clamp(max, 1, MaxPageSize);
        var page = await GetUsersPageAsync($"users?first={first}&max={max}", cancellationToken).ConfigureAwait(false);
        if (page.First != first || page.Max != max)
        {
            throw GuardSpiProtocol.Error($"page envelope echoes first={page.First}, max={page.Max} for a request of first={first}, max={max}");
        }

        return page;
    }

    /// <summary>Lists every managed-group member, paging to completion.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Members.</returns>
    public async Task<IReadOnlyList<GuardSpiVerdict>> ListManagedMembersAsync(CancellationToken cancellationToken)
    {
        var all = new List<GuardSpiVerdict>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var pageIndex = 0; pageIndex < MaxPages; pageIndex++)
        {
            var page = await ListManagedMembersPageAsync(pageIndex * DefaultPageSize, DefaultPageSize, cancellationToken).ConfigureAwait(false);
            foreach (var user in page.Users.Where(u => seen.Add(u.User.Id)))
            {
                all.Add(user);
            }

            if (!page.HasMoreAfter)
            {
                return all;
            }
        }

        throw new KeycloakApiException($"Guard SPI managed-member listing exceeded {MaxPages * DefaultPageSize} users; refusing a partial list.");
    }

    /// <summary>Not offered by the Guard SPI: use <see cref="ListManagedMembersAsync"/>.</summary>
    /// <inheritdoc />
    public override Task<KeycloakGroup?> FindGroupAsync(string name, CancellationToken cancellationToken)
        => throw NotSupported("group lookup (use ListManagedMembersAsync)");

    /// <summary>Not offered by the Guard SPI: use <see cref="ListManagedMembersAsync"/>.</summary>
    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakUser>> GetGroupMembersAsync(string groupId, CancellationToken cancellationToken)
        => throw NotSupported("group member listing by id (use ListManagedMembersAsync)");

    /// <inheritdoc />
    public override async Task<IReadOnlyList<KeycloakGroup>> GetUserGroupsAsync(string sub, CancellationToken cancellationToken)
    {
        var verdict = await GetVerdictAsync(sub, cancellationToken).ConfigureAwait(false)
            ?? throw new KeycloakApiException("Guard SPI: user not found", 404, null);
        return verdict.Groups.Select(p => new KeycloakGroup { Name = p.Split('/').Last(), Path = p }).ToList();
    }

    /// <inheritdoc />
    public override async Task<IReadOnlyList<KeycloakRole>> GetEffectiveRealmRolesAsync(string sub, CancellationToken cancellationToken)
    {
        var verdict = await GetVerdictAsync(sub, cancellationToken).ConfigureAwait(false)
            ?? throw new KeycloakApiException("Guard SPI: user not found", 404, null);
        return verdict.EffectiveRealmRoles.Select(r => new KeycloakRole { Name = r }).ToList();
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakRole>> GetEffectiveClientRolesAsync(string sub, string clientUuid, CancellationToken cancellationToken)
        => throw NotSupported("per-client role listing (use GetVerdictAsync)");

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakClient>> ListClientsAsync(CancellationToken cancellationToken)
        => throw NotSupported("client listing");

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakClient>> ListClientsAsync(bool bypassCache, CancellationToken cancellationToken)
        => throw NotSupported("client listing");

    /// <inheritdoc />
    public override Task<IReadOnlySet<string>> GetServiceAccountUserIdsAsync(bool bypassCache, CancellationToken cancellationToken)
        => throw NotSupported("service-account listing (the SPI refuses service accounts itself)");

    /// <inheritdoc />
    public override Task<KeycloakRole?> GetRealmRoleAsync(string name, CancellationToken cancellationToken)
        => throw NotSupported("role lookup");

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakRole>> GetRoleCompositesAsync(string roleId, CancellationToken cancellationToken)
        => throw NotSupported("role composites");

    /// <inheritdoc />
    public override Task<KeycloakRealm> GetRealmAsync(CancellationToken cancellationToken)
        => throw NotSupported("realm settings");

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakRequiredAction>> GetRequiredActionsAsync(CancellationToken cancellationToken)
        => throw NotSupported("required actions");

    /// <inheritdoc />
    public override Task<IReadOnlyList<KeycloakAdminEvent>> GetAdminEventsAsync(long dateFromEpochMs, int first, int max, IReadOnlyList<string> resourceTypes, CancellationToken cancellationToken)
        => throw NotSupported("Admin Events (Tier 2 pushes signed webhooks instead)");

    /// <inheritdoc />
    public override async Task<KeycloakCreateResult> CreateMediaUserAsync(CreateKeycloakUserRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var hasPassword = !string.IsNullOrEmpty(request.Password);
        var hasPasswordHash = request.PasswordHash is not null;
        var passwordModes = (hasPassword ? 1 : 0) + (hasPasswordHash ? 1 : 0) + (request.SendUpdatePasswordEmail ? 1 : 0);
        if (passwordModes > 1)
        {
            throw new ArgumentException("password, passwordHash and sendUpdatePasswordEmail are mutually exclusive", nameof(request));
        }

        if (request.SendUpdatePasswordEmail && string.IsNullOrWhiteSpace(request.Email))
        {
            throw new ArgumentException("sendUpdatePasswordEmail requires an email", nameof(request));
        }

        // Never send emailVerified: the SPI defaults it to false and only an email round-trip may set it.
        var payload = new Dictionary<string, object?>
        {
            ["username"] = request.Username,
            ["firstName"] = request.FirstName,
            ["lastName"] = request.LastName,
            ["roles"] = request.RealmRoles.ToList()
        };
        if (!string.IsNullOrWhiteSpace(request.Email))
        {
            payload["email"] = request.Email.Trim();
        }

        if (hasPassword)
        {
            payload["password"] = request.Password;
        }
        else if (hasPasswordHash)
        {
            payload["passwordHash"] = new Dictionary<string, object>
            {
                ["algorithm"] = request.PasswordHash!.Algorithm,
                ["iterations"] = request.PasswordHash.Iterations,
                ["salt"] = request.PasswordHash.SaltBase64,
                ["hash"] = request.PasswordHash.HashBase64
            };
        }
        else if (request.SendUpdatePasswordEmail)
        {
            payload["sendUpdatePasswordEmail"] = true;
        }

        HttpStatusCode status;
        string body;
        Uri? location;
        try
        {
            (status, body, location) = await SendWithLocationAsync(HttpMethod.Post, "users", payload, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            // The request may have been committed before the connection dropped: never retry blindly.
            throw new GuardSpiCreateOutcomeUnknownException(request.Username, null, "the create request failed in transit (" + ex.Message + ")", ex);
        }

        if (status != HttpStatusCode.Created)
        {
            throw Failure(status, body, "create");
        }

        var locationSub = SubFromLocation(location);
        GuardSpiVerdict created;
        try
        {
            created = GuardSpiVerdict.FromWire(JsonSerializer.Deserialize<GuardSpiUserWire>(body, HttpHelpers.Json));
        }
        catch (Exception ex) when (ex is JsonException or KeycloakApiException)
        {
            // 201 means Keycloak committed the user; surface the id we know instead of dropping it.
            throw new GuardSpiCreateOutcomeUnknownException(request.Username, locationSub, "create returned 201 with a malformed user (" + ex.Message + ")", ex);
        }

        if (locationSub is not null && !string.Equals(locationSub, created.User.Id, StringComparison.Ordinal))
        {
            throw GuardSpiProtocol.Error($"create Location names '{locationSub}' but the body names '{created.User.Id}'", 201, body);
        }

        if (!string.Equals(created.User.Username, request.Username, StringComparison.OrdinalIgnoreCase))
        {
            throw GuardSpiProtocol.Error($"create returned username '{created.User.Username}' for '{request.Username}'", 201, body);
        }

        var setup = created.PasswordSetup;
        if (setup is null || !GuardSpiProtocol.PasswordSetupValues.Contains(setup, StringComparer.Ordinal))
        {
            throw GuardSpiProtocol.Error($"create returned passwordSetup '{setup ?? "(missing)"}'", 201, body);
        }

        var expected = hasPassword
            ? new[] { "password_set" }
            : hasPasswordHash
                ? new[] { "hash_imported" }
                : request.SendUpdatePasswordEmail ? new[] { "email_queued", "email_failed" } : new[] { "none" };
        if (!expected.Contains(setup, StringComparer.Ordinal))
        {
            throw GuardSpiProtocol.Error($"create returned passwordSetup '{setup}' but '{string.Join("|", expected)}' was expected", 201, body);
        }

        if (!created.Eligible)
        {
            throw GuardSpiProtocol.Error("create returned a user the SPI itself reports as ineligible (" + string.Join(", ", created.RefusalReasons) + ")", 201, body);
        }

        if (setup == "email_failed")
        {
            _logger.LogWarning("KeycloakSync: Guard SPI created {User} but could not queue the update-password email.", request.Username);
        }

        return new KeycloakCreateResult { Sub = created.User.Id, PasswordSetup = setup };
    }

    /// <inheritdoc />
    public override async Task SetPasswordAsync(string sub, string password, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Put, $"users/{Seg(sub)}/password", new Dictionary<string, string> { ["password"] = password }, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.NoContent)
        {
            throw Failure(status, body, "password");
        }
    }

    /// <summary>Deletes a user. Requires exactly 204; a 404 is preserved as a <see cref="KeycloakApiException"/> with <c>StatusCode = 404</c>.</summary>
    /// <inheritdoc />
    public override async Task DeleteUserAsync(string sub, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Delete, $"users/{Seg(sub)}", null, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.NoContent)
        {
            throw Failure(status, body, "delete");
        }
    }

    /// <summary>Grants and/or revokes allowlisted media roles on a Keycloak user via <c>POST /users/{sub}/media-roles</c>.</summary>
    /// <inheritdoc />
    public override async Task<GuardSpiVerdict> UpdateMediaRolesAsync(string sub, IReadOnlyList<string> grant, IReadOnlyList<string> revoke, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sub))
        {
            throw new ArgumentException("sub is required", nameof(sub));
        }

        var grantList = (grant ?? Array.Empty<string>()).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.Ordinal).ToList();
        var revokeList = (revoke ?? Array.Empty<string>()).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.Ordinal).ToList();
        if (grantList.Count == 0 && revokeList.Count == 0)
        {
            throw new ArgumentException("At least one role to grant or revoke is required.", nameof(grant));
        }

        var payload = new Dictionary<string, object>
        {
            ["grant"] = grantList,
            ["revoke"] = revokeList
        };
        var (status, body) = await SendAsync(HttpMethod.Post, $"users/{Seg(sub)}/media-roles", payload, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.OK)
        {
            throw Failure(status, body, "media-roles");
        }

        GuardSpiVerdict verdict;
        try
        {
            verdict = GuardSpiVerdict.FromWire(JsonSerializer.Deserialize<GuardSpiUserWire>(body, HttpHelpers.Json));
        }
        catch (Exception ex) when (ex is JsonException or KeycloakApiException)
        {
            throw GuardSpiProtocol.Error("media-roles returned a malformed user (" + ex.Message + ")", 200, body);
        }

        if (!string.Equals(verdict.User.Id, sub, StringComparison.Ordinal))
        {
            throw GuardSpiProtocol.Error($"media-roles returned user '{verdict.User.Id}' for '{sub}'", 200, body);
        }

        return verdict;
    }

    /// <summary>Parses a Guard SPI error body, or returns null when it is not one.</summary>
    /// <param name="body">The body.</param>
    /// <returns>The error, or null.</returns>
    internal static GuardSpiErrorWire? TryParseError(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            var error = JsonSerializer.Deserialize<GuardSpiErrorWire>(body, HttpHelpers.Json);
            return error?.Error is null ? null : error;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <inheritdoc />
    protected override string BaseUrl(OidcEndpoints endpoints) => endpoints.RealmBaseUrl + "/media-bridge";

    private static KeycloakApiException Failure(HttpStatusCode status, string body, string what)
    {
        var code = (int)status;
        var error = TryParseError(body);
        if ((code >= 200 && code <= 299) || error is null)
        {
            // A different 2xx, or an error without the documented body, breaks the contract.
            return new KeycloakApiException($"Guard SPI protocol error: {what} returned HTTP {code}: {HttpHelpers.Truncate(body, 200)}", code, body) { IsProtocolError = true };
        }

        return new KeycloakApiException($"Guard SPI {what} returned HTTP {code}: {error.Describe()}", code, body) { GuardError = error };
    }

    private static KeycloakApiException NotSupported(string what)
        => new($"The Guard SPI backend does not provide {what}.", 501, null);

    private static string? SubFromLocation(Uri? location)
    {
        if (location is null)
        {
            return null;
        }

        var path = location.IsAbsoluteUri ? location.AbsolutePath : location.OriginalString.Split('?')[0];
        var last = path.TrimEnd('/').Split('/').LastOrDefault();
        return string.IsNullOrEmpty(last) ? null : Uri.UnescapeDataString(last);
    }

    private async Task<GuardSpiUserPage> GetUsersPageAsync(string relative, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Get, relative, null, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.OK)
        {
            throw Failure(status, body, "user listing");
        }

        GuardSpiUserPageWire? wire;
        try
        {
            wire = JsonSerializer.Deserialize<GuardSpiUserPageWire>(body, HttpHelpers.Json);
        }
        catch (JsonException ex)
        {
            throw GuardSpiProtocol.Error("user listing is not JSON: " + ex.Message, 200, body);
        }

        if (wire?.First is null || wire.Max is null || wire.Count is null || wire.Users is null)
        {
            throw GuardSpiProtocol.Error("user listing envelope must carry first, max, count and users", 200, body);
        }

        if (wire.Count != wire.Users.Count)
        {
            throw GuardSpiProtocol.Error($"user listing count {wire.Count} != {wire.Users.Count} users", 200, body);
        }

        if (wire.RawCount is { } raw && (raw < wire.Count || raw > wire.Max))
        {
            throw GuardSpiProtocol.Error($"user listing rawCount {raw} must be between count {wire.Count} and max {wire.Max}", 200, body);
        }

        return new GuardSpiUserPage
        {
            First = wire.First.Value,
            Max = wire.Max.Value,
            RawCount = wire.RawCount,
            HasMore = wire.HasMore,
            Users = wire.Users.Select(GuardSpiVerdict.FromWire).ToList()
        };
    }
}

/// <summary>A validated page of Guard SPI users.</summary>
public sealed class GuardSpiUserPage
{
    /// <summary>Gets or sets the offset.</summary>
    public int First { get; set; }

    /// <summary>Gets or sets the page size.</summary>
    public int Max { get; set; }

    /// <summary>Gets or sets the users.</summary>
    public IReadOnlyList<GuardSpiVerdict> Users { get; set; } = Array.Empty<GuardSpiVerdict>();

    /// <summary>Gets or sets the raw member count of the slice before service accounts were filtered, or null when the SPI omits it.</summary>
    public int? RawCount { get; set; }

    /// <summary>Gets or sets the SPI's own "more members may follow" flag, or null when the SPI omits it.</summary>
    public bool? HasMore { get; set; }

    /// <summary>
    /// Gets a value indicating whether paging must continue: the SPI's <c>hasMore</c> when present, else
    /// a full raw slice (<c>rawCount == max</c>), else (older SPIs) any non-empty page — a short page
    /// is not proof of the end because service accounts are filtered out of each slice.
    /// </summary>
    public bool HasMoreAfter => HasMore ?? (RawCount is { } raw ? raw >= Max : Users.Count > 0);
}

/// <summary>
/// Thrown when a Guard SPI create may or may not have been committed (transport failure after sending,
/// or a 201 whose body could not be read). The user must be recovered by an exact lookup, not re-created.
/// </summary>
public sealed class GuardSpiCreateOutcomeUnknownException : KeycloakApiException
{
    /// <summary>Initializes a new instance of the <see cref="GuardSpiCreateOutcomeUnknownException"/> class.</summary>
    /// <param name="username">The requested username.</param>
    /// <param name="sub">The id from the <c>Location</c> header, when known.</param>
    /// <param name="detail">What went wrong.</param>
    /// <param name="inner">The cause.</param>
    public GuardSpiCreateOutcomeUnknownException(string username, string? sub, string detail, Exception inner)
        : base($"Guard SPI create of '{username}' has an unknown outcome: {detail}. The user may exist{(sub is null ? string.Empty : " as " + sub)}; look it up by username before retrying.", inner)
    {
        Username = username;
        Sub = sub;
    }

    /// <summary>Gets the requested username.</summary>
    public string Username { get; }

    /// <summary>Gets the id from the <c>Location</c> header, when known.</summary>
    public string? Sub { get; }
}
