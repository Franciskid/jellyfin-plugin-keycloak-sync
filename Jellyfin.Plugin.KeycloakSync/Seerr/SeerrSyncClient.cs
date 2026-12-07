using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Seerr;

/// <summary>A Seerr user (subset).</summary>
public sealed class SeerrUser
{
    /// <summary>Gets or sets the id.</summary>
    [JsonPropertyName("id")]
    public int Id { get; set; }

    /// <summary>Gets or sets the permission bitmask.</summary>
    [JsonPropertyName("permissions")]
    public long? Permissions { get; set; }

    /// <summary>Gets or sets the Jellyfin user id Seerr stores (32 hex chars, no dashes).</summary>
    [JsonPropertyName("jellyfinUserId")]
    public string? JellyfinUserId { get; set; }

    /// <summary>Gets or sets the Jellyfin username.</summary>
    [JsonPropertyName("jellyfinUsername")]
    public string? JellyfinUsername { get; set; }

    /// <summary>Gets or sets the display name.</summary>
    [JsonPropertyName("displayName")]
    public string? DisplayName { get; set; }
}

/// <summary>Seerr status and security settings (health check).</summary>
public sealed class SeerrAudit
{
    /// <summary>Gets or sets the version.</summary>
    public string? Version { get; set; }

    /// <summary>Gets or sets a value indicating whether the version is in the tested 3.4.x-3.x range.</summary>
    public bool VersionTested { get; set; }

    /// <summary>Gets or sets <c>localLogin</c>.</summary>
    public bool? LocalLogin { get; set; }

    /// <summary>Gets or sets <c>newPlexLogin</c>.</summary>
    public bool? NewPlexLogin { get; set; }
}

/// <summary>
/// Seerr (3.4+) access sync through its API key. The key executes as Seerr user 1 and therefore
/// bypasses Seerr's own admin-delete protection, so every update and delete first re-reads the
/// target and requires BOTH <c>id != 1</c> AND <c>(permissions &amp; ADMIN) == 0</c> (P1-17).
/// Role added: <c>POST /api/v1/user/import-from-jellyfin</c> (no local password copy) + default
/// permissions. Role removed: <c>permissions: 0</c>. Confirmed deletion: <c>DELETE /api/v1/user/{id}</c>
/// (cascades the user's requests).
/// </summary>
public sealed class SeerrSyncClient
{
    /// <summary>Seerr's ADMIN permission bit.</summary>
    public const long AdminPermission = 2;

    /// <summary>Lowest tested version.</summary>
    public static readonly Version MinTested = new(3, 4, 0);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SecretStore _secrets;
    private readonly ILogger<SeerrSyncClient> _logger;

    /// <summary>Initializes a new instance of the <see cref="SeerrSyncClient"/> class.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="secrets">Secrets.</param>
    /// <param name="logger">Logger.</param>
    public SeerrSyncClient(IHttpClientFactory httpClientFactory, SecretStore secrets, ILogger<SeerrSyncClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _secrets = secrets;
        _logger = logger;
    }

    /// <summary>Gets a value indicating whether Seerr sync is configured.</summary>
    public bool IsConfigured => Plugin.Config.EnableSeerrSync
        && !string.IsNullOrWhiteSpace(Plugin.Config.SeerrUrl)
        && !string.IsNullOrEmpty(_secrets.Get(SecretKind.SeerrApiKey));

    /// <summary>
    /// The admin guard: a Seerr user may be updated or deleted only when it is not user 1 AND does
    /// not hold the ADMIN bit.
    /// </summary>
    /// <param name="user">The Seerr user.</param>
    /// <returns>Whether the user is protected.</returns>
    public static bool IsProtected(SeerrUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        // A user without an explicit permissions value is treated as protected (fail closed).
        return user.Id == 1 || user.Permissions is not { } permissions || (permissions & AdminPermission) != 0;
    }

    /// <summary>Whether a version is inside the tested range (3.4.0 up to, not including, 4.0).</summary>
    /// <param name="version">The version string, e.g. <c>3.5.2</c> or <c>v3.5.2</c>.</param>
    /// <returns>Whether tested.</returns>
    public static bool IsTestedVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return false;
        }

        var core = version.Trim().TrimStart('v', 'V').Split('-', '+')[0];
        return System.Version.TryParse(core, out var parsed) && parsed >= MinTested && parsed.Major == 3;
    }

    /// <summary>Normalizes a Jellyfin id the way Seerr stores it.</summary>
    /// <param name="jellyfinUserId">The id.</param>
    /// <returns>32 lower-case hex chars.</returns>
    public static string SeerrJellyfinId(Guid jellyfinUserId) => jellyfinUserId.ToString("N", CultureInfo.InvariantCulture);

    /// <summary>Reads version and login settings.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The audit.</returns>
    public async Task<SeerrAudit> AuditAsync(CancellationToken cancellationToken)
    {
        var audit = new SeerrAudit();
        using (var status = await GetDocumentAsync("api/v1/status", cancellationToken).ConfigureAwait(false))
        {
            audit.Version = status.RootElement.TryGetProperty("version", out var v) ? v.GetString() : null;
            audit.VersionTested = IsTestedVersion(audit.Version);
        }

        using (var main = await GetDocumentAsync("api/v1/settings/main", cancellationToken).ConfigureAwait(false))
        {
            audit.LocalLogin = main.RootElement.TryGetProperty("localLogin", out var l) && l.ValueKind is JsonValueKind.True or JsonValueKind.False ? l.GetBoolean() : null;
            audit.NewPlexLogin = main.RootElement.TryGetProperty("newPlexLogin", out var p) && p.ValueKind is JsonValueKind.True or JsonValueKind.False ? p.GetBoolean() : null;
        }

        return audit;
    }

    /// <summary>Finds the Seerr user of a Jellyfin user.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="knownSeerrId">A cached Seerr id to try first.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The user or null.</returns>
    public async Task<SeerrUser?> FindByJellyfinIdAsync(Guid jellyfinUserId, int? knownSeerrId, CancellationToken cancellationToken)
    {
        var target = SeerrJellyfinId(jellyfinUserId);
        if (knownSeerrId is { } id)
        {
            var byId = await GetUserAsync(id, cancellationToken).ConfigureAwait(false);
            if (byId is not null && Matches(byId, target))
            {
                return byId;
            }
        }

        const int PageSize = 100;
        for (var skip = 0; skip < 20_000; skip += PageSize)
        {
            using var doc = await GetDocumentAsync($"api/v1/user?take={PageSize}&skip={skip}&sort=created", cancellationToken).ConfigureAwait(false);
            if (!doc.RootElement.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var page = results.Deserialize<List<SeerrUser>>(HttpHelpers.Json) ?? new List<SeerrUser>();
            var match = page.FirstOrDefault(u => Matches(u, target));
            if (match is not null)
            {
                return match;
            }

            if (page.Count < PageSize)
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>Imports a Jellyfin user into Seerr (or finds it), then ensures the default permissions.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="knownSeerrId">A cached Seerr id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The Seerr user.</returns>
    public async Task<SeerrUser?> GrantAsync(Guid jellyfinUserId, int? knownSeerrId, CancellationToken cancellationToken)
    {
        var user = await FindByJellyfinIdAsync(jellyfinUserId, knownSeerrId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            var (status, body) = await SendAsync(HttpMethod.Post, "api/v1/user/import-from-jellyfin", new { jellyfinUserIds = new[] { SeerrJellyfinId(jellyfinUserId) } }, cancellationToken).ConfigureAwait(false);
            if ((int)status is < 200 or > 299)
            {
                throw new InvalidOperationException($"Seerr import-from-jellyfin failed with HTTP {(int)status}: {HttpHelpers.Truncate(body, 200)}");
            }

            user = await FindByJellyfinIdAsync(jellyfinUserId, null, cancellationToken).ConfigureAwait(false);
            if (user is null)
            {
                return null;
            }
        }

        if (IsProtected(user))
        {
            _logger.LogInformation("KeycloakSync: Seerr user {Id} is an admin; leaving its permissions alone.", user.Id);
            return user;
        }

        var defaults = Plugin.Config.SeerrDefaultPermissions;
        if (user.Permissions == 0 && defaults != 0)
        {
            await SetPermissionsAsync(user.Id, defaults, jellyfinUserId, cancellationToken).ConfigureAwait(false);
            user.Permissions = defaults;
        }

        return user;
    }

    /// <summary>Sets a non-admin Seerr user's permissions (0 = revoke).</summary>
    /// <param name="seerrUserId">The Seerr id.</param>
    /// <param name="permissions">The bitmask.</param>
    /// <param name="expectedJellyfinUserId">The Jellyfin user the Seerr user must still belong to.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task SetPermissionsAsync(int seerrUserId, long permissions, Guid expectedJellyfinUserId, CancellationToken cancellationToken)
    {
        if ((permissions & AdminPermission) != 0)
        {
            throw new InvalidOperationException("The plugin never grants the Seerr ADMIN permission.");
        }

        var current = await GetUserAsync(seerrUserId, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Seerr user {seerrUserId} does not exist.");
        EnsureMutable(current, seerrUserId, expectedJellyfinUserId, "change");

        var (status, body) = await SendAsync(HttpMethod.Put, $"api/v1/user/{seerrUserId}", new { permissions }, cancellationToken).ConfigureAwait(false);
        if ((int)status is < 200 or > 299)
        {
            throw new InvalidOperationException($"Seerr permission update failed with HTTP {(int)status}: {HttpHelpers.Truncate(body, 200)}");
        }
    }

    /// <summary>Deletes a non-admin Seerr user (cascades its requests).</summary>
    /// <param name="seerrUserId">The Seerr id.</param>
    /// <param name="expectedJellyfinUserId">The Jellyfin user the Seerr user must still belong to.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task DeleteAsync(int seerrUserId, Guid expectedJellyfinUserId, CancellationToken cancellationToken)
    {
        var current = await GetUserAsync(seerrUserId, cancellationToken).ConfigureAwait(false);
        if (current is null)
        {
            return;
        }

        EnsureMutable(current, seerrUserId, expectedJellyfinUserId, "delete");

        var (status, body) = await SendAsync(HttpMethod.Delete, $"api/v1/user/{seerrUserId}", null, cancellationToken).ConfigureAwait(false);
        if (status != HttpStatusCode.NotFound && (int)status is < 200 or > 299)
        {
            throw new InvalidOperationException($"Seerr delete failed with HTTP {(int)status}: {HttpHelpers.Truncate(body, 200)}");
        }
    }

    // Re-read checks: protected users and users that no longer belong to the expected Jellyfin user are never touched.
    private static void EnsureMutable(SeerrUser current, int seerrUserId, Guid expectedJellyfinUserId, string what)
    {
        if (current.Permissions is null)
        {
            throw new InvalidOperationException($"Refusing to {what} Seerr user {seerrUserId}: Seerr returned no explicit permissions value.");
        }

        if (IsProtected(current))
        {
            throw new InvalidOperationException($"Refusing to {what} Seerr user {seerrUserId}: it is user 1 or holds the ADMIN permission.");
        }

        if (!Matches(current, SeerrJellyfinId(expectedJellyfinUserId)))
        {
            throw new InvalidOperationException($"Refusing to {what} Seerr user {seerrUserId}: it is no longer linked to Jellyfin user {SeerrJellyfinId(expectedJellyfinUserId)}.");
        }
    }

    private static bool Matches(SeerrUser user, string target)
        => !string.IsNullOrEmpty(user.JellyfinUserId)
           && string.Equals(user.JellyfinUserId.Replace("-", string.Empty, StringComparison.Ordinal), target, StringComparison.OrdinalIgnoreCase);

    private async Task<SeerrUser?> GetUserAsync(int id, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Get, $"api/v1/user/{id}", null, cancellationToken).ConfigureAwait(false);
        if (status == HttpStatusCode.NotFound)
        {
            return null;
        }

        if ((int)status is < 200 or > 299)
        {
            throw new InvalidOperationException($"Seerr user lookup failed with HTTP {(int)status}.");
        }

        return JsonSerializer.Deserialize<SeerrUser>(body, HttpHelpers.Json);
    }

    private async Task<JsonDocument> GetDocumentAsync(string relative, CancellationToken cancellationToken)
    {
        var (status, body) = await SendAsync(HttpMethod.Get, relative, null, cancellationToken).ConfigureAwait(false);
        if ((int)status is < 200 or > 299)
        {
            throw new InvalidOperationException($"Seerr {relative} returned HTTP {(int)status}.");
        }

        return JsonDocument.Parse(body);
    }

    private async Task<(HttpStatusCode Status, string Body)> SendAsync(HttpMethod method, string relative, object? payload, CancellationToken cancellationToken)
    {
        var baseUrl = HttpHelpers.TrimSlash(Plugin.Config.SeerrUrl);
        var apiKey = _secrets.Get(SecretKind.SeerrApiKey);
        if (string.IsNullOrEmpty(baseUrl) || string.IsNullOrEmpty(apiKey))
        {
            throw new InvalidOperationException("Seerr URL or API key is not configured.");
        }

        using var cts = HttpHelpers.WithTimeout(cancellationToken);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var request = new HttpRequestMessage(method, baseUrl + "/" + relative);
        request.Headers.Add("X-Api-Key", apiKey);
        if (payload is not null)
        {
            request.Content = JsonContent.Create(payload, payload.GetType(), options: HttpHelpers.Json);
        }

        using var response = await client.SendAsync(request, cts.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        return (response.StatusCode, body);
    }
}
