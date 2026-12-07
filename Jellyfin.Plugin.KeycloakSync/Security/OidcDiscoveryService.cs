using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>Resolved OIDC endpoints, with back-channel origins already rewritten.</summary>
public sealed class OidcEndpoints
{
    /// <summary>Gets or sets the URL discovery was fetched from.</summary>
    public string DiscoveryUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the issuer Keycloak advertises.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Gets or sets the issuer tokens must carry (<c>KeycloakPublicIssuer</c>).</summary>
    public string ExpectedIssuer { get; set; } = string.Empty;

    /// <summary>Gets a value indicating whether the advertised issuer equals the expected one.</summary>
    public bool IssuerMatches => string.Equals(Issuer, ExpectedIssuer, StringComparison.Ordinal);

    /// <summary>Gets or sets the (back-channel) token endpoint.</summary>
    public string TokenEndpoint { get; set; } = string.Empty;

    /// <summary>Gets or sets the (back-channel) JWKS URI.</summary>
    public string JwksUri { get; set; } = string.Empty;

    /// <summary>Gets or sets the (back-channel) logout endpoint.</summary>
    public string EndSessionEndpoint { get; set; } = string.Empty;

    /// <summary>Gets or sets the back-channel realm base, <c>{base}/realms/{realm}</c>.</summary>
    public string RealmBaseUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the back-channel Admin API base, <c>{base}/admin/realms/{realm}</c>.</summary>
    public string AdminRealmBaseUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the advertised grant types.</summary>
    public IReadOnlyList<string> GrantTypesSupported { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets a value indicating whether back-channel origins were rewritten to the internal URL.</summary>
    public bool RewrittenToInternal { get; set; }

    /// <summary>Gets or sets when discovery was fetched.</summary>
    public DateTimeOffset FetchedAt { get; set; }
}

/// <summary>Thrown when the Keycloak connection is not configured or not trustworthy.</summary>
public sealed class OidcConfigurationException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="OidcConfigurationException"/> class.</summary>
    public OidcConfigurationException()
    {
    }

    /// <summary>Initializes a new instance of the <see cref="OidcConfigurationException"/> class.</summary>
    /// <param name="message">The message.</param>
    public OidcConfigurationException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="OidcConfigurationException"/> class.</summary>
    /// <param name="message">The message.</param>
    /// <param name="innerException">The cause.</param>
    public OidcConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Source of the realm's JWKS document.</summary>
public interface IJwksSource
{
    /// <summary>Fetches the JWKS JSON.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The JWKS document.</returns>
    Task<string> GetJwksJsonAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Fetches OIDC discovery from <c>KeycloakInternalUrl</c> when set (else <c>KeycloakPublicUrl</c>),
/// rewrites the back-channel token, JWKS, logout and Admin API origins to the internal URL, and
/// checks the advertised issuer against <c>KeycloakPublicIssuer</c>. Cached for 10 minutes;
/// concurrent callers share one in-flight fetch (no lock is held across I/O).
/// </summary>
public sealed class OidcDiscoveryService : IJwksSource
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromMinutes(10);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _time;
    private readonly ILogger<OidcDiscoveryService> _logger;
    private readonly object _sync = new();
    private OidcEndpoints? _cached;
    private string? _cachedFingerprint;
    private Task<OidcEndpoints>? _inflight;

    /// <summary>Initializes a new instance of the <see cref="OidcDiscoveryService"/> class.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public OidcDiscoveryService(IHttpClientFactory httpClientFactory, TimeProvider time, ILogger<OidcDiscoveryService> logger)
    {
        _httpClientFactory = httpClientFactory;
        _time = time;
        _logger = logger;
    }

    /// <summary>Computes the issuer tokens must carry.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The expected issuer, or empty when not configured.</returns>
    public static string ExpectedIssuer(PluginConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (!string.IsNullOrWhiteSpace(config.KeycloakPublicIssuer))
        {
            return HttpHelpers.TrimSlash(config.KeycloakPublicIssuer);
        }

        if (string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) || string.IsNullOrWhiteSpace(config.Realm))
        {
            return string.Empty;
        }

        return HttpHelpers.TrimSlash(config.KeycloakPublicUrl) + "/realms/" + Uri.EscapeDataString(config.Realm.Trim());
    }

    /// <summary>Gets the base URL used for server-to-server calls.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>The internal URL when set, else the public URL.</returns>
    public static string BackChannelBase(PluginConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        return !string.IsNullOrWhiteSpace(config.KeycloakInternalUrl)
            ? HttpHelpers.TrimSlash(config.KeycloakInternalUrl)
            : HttpHelpers.TrimSlash(config.KeycloakPublicUrl);
    }

    /// <summary>
    /// Rewrites an advertised (public) endpoint to the back-channel base: a public-base prefix is
    /// swapped for the internal base, otherwise only the origin (scheme, host, port) is replaced.
    /// </summary>
    /// <param name="advertised">The advertised URL.</param>
    /// <param name="publicBase">The public base URL.</param>
    /// <param name="internalBase">The internal base URL (blank = no rewrite).</param>
    /// <returns>The rewritten URL.</returns>
    public static string RewriteToBackChannel(string advertised, string publicBase, string internalBase)
    {
        if (string.IsNullOrWhiteSpace(advertised) || string.IsNullOrWhiteSpace(internalBase))
        {
            return advertised;
        }

        publicBase = HttpHelpers.TrimSlash(publicBase);
        internalBase = HttpHelpers.TrimSlash(internalBase);
        if (!string.IsNullOrEmpty(publicBase) && advertised.StartsWith(publicBase + "/", StringComparison.OrdinalIgnoreCase))
        {
            return internalBase + advertised[publicBase.Length..];
        }

        if (!Uri.TryCreate(advertised, UriKind.Absolute, out var source) || !Uri.TryCreate(internalBase, UriKind.Absolute, out var target))
        {
            return advertised;
        }

        var builder = new UriBuilder(source) { Scheme = target.Scheme, Host = target.Host, Port = target.Port };
        return builder.Uri.ToString();
    }

    /// <summary>
    /// Refuses a discovery endpoint that leaves the configured Keycloak: the advertised URL must be on the
    /// public or back-channel origin, and the final (rewritten) URL on the back-channel origin under
    /// <c>{base path}/realms/{realm}/</c>.
    /// </summary>
    /// <param name="name">The discovery field.</param>
    /// <param name="advertised">The advertised value (may be blank when defaulted).</param>
    /// <param name="final">The URL the plugin will call.</param>
    /// <param name="publicBase">The public base.</param>
    /// <param name="backChannel">The back-channel base.</param>
    /// <param name="realmPath"><c>/realms/{escaped realm}</c>.</param>
    public static void ConstrainEndpoint(string name, string advertised, string final, string publicBase, string backChannel, string realmPath)
    {
        if (!Uri.TryCreate(backChannel, UriKind.Absolute, out var backUri))
        {
            throw new OidcConfigurationException("The Keycloak URL is not an absolute URL.");
        }

        if (!string.IsNullOrWhiteSpace(advertised))
        {
            var allowedOrigins = new List<string> { Origin(backUri) };
            if (Uri.TryCreate(publicBase, UriKind.Absolute, out var publicUri))
            {
                allowedOrigins.Add(Origin(publicUri));
            }

            if (!Uri.TryCreate(advertised, UriKind.Absolute, out var advertisedUri) || !allowedOrigins.Contains(Origin(advertisedUri), StringComparer.OrdinalIgnoreCase))
            {
                throw new OidcConfigurationException($"Discovery {name} '{advertised}' is not on the configured Keycloak origin.");
            }
        }

        var requiredPrefix = backUri.AbsolutePath.TrimEnd('/') + realmPath + "/";
        if (!Uri.TryCreate(final, UriKind.Absolute, out var finalUri)
            || !string.Equals(Origin(finalUri), Origin(backUri), StringComparison.OrdinalIgnoreCase)
            || !finalUri.AbsolutePath.StartsWith(requiredPrefix, StringComparison.Ordinal)
            || finalUri.AbsolutePath.Contains("/../", StringComparison.Ordinal)
            || !string.IsNullOrEmpty(finalUri.UserInfo))
        {
            throw new OidcConfigurationException($"Discovery {name} '{final}' must stay on {Origin(backUri)} under {requiredPrefix}.");
        }

        static string Origin(Uri uri) => uri.Scheme + "://" + uri.Host + ":" + uri.Port.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Drops the cache (after a configuration change).</summary>
    public void Invalidate()
    {
        lock (_sync)
        {
            _cached = null;
            _cachedFingerprint = null;
        }
    }

    /// <summary>Gets the endpoints (cached), without enforcing the issuer match.</summary>
    /// <param name="forceRefresh">Bypass the cache.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The endpoints.</returns>
    public Task<OidcEndpoints> GetAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var fingerprint = string.Join('|', config.KeycloakPublicUrl, config.KeycloakInternalUrl, config.Realm, config.KeycloakPublicIssuer);
        lock (_sync)
        {
            if (!forceRefresh && _cached is not null && _cachedFingerprint == fingerprint && _time.GetUtcNow() - _cached.FetchedAt < CacheLifetime)
            {
                return Task.FromResult(_cached);
            }

            // A forced refresh never joins a fetch that started earlier: it must observe Keycloak as it is now.
            if (!forceRefresh && _inflight is { IsCompleted: false } && _cachedFingerprint == fingerprint)
            {
                return _inflight;
            }

            _cachedFingerprint = fingerprint;
            _inflight = FetchAsync(config, fingerprint, cancellationToken);
            return _inflight;
        }
    }

    /// <summary>Gets the endpoints (cached) and refuses to continue when the issuer does not match.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The trusted endpoints.</returns>
    public Task<OidcEndpoints> GetTrustedAsync(CancellationToken cancellationToken)
        => GetTrustedAsync(false, cancellationToken);

    /// <summary>Gets the endpoints and refuses to continue when the issuer does not match.</summary>
    /// <param name="forceRefresh">Bypass the in-memory cache (and any earlier in-flight fetch).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The trusted endpoints.</returns>
    public async Task<OidcEndpoints> GetTrustedAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        var endpoints = await GetAsync(forceRefresh, cancellationToken).ConfigureAwait(false);
        if (!endpoints.IssuerMatches)
        {
            throw new OidcConfigurationException(
                $"Keycloak advertises issuer '{endpoints.Issuer}' but tokens must carry '{endpoints.ExpectedIssuer}'. Set KC_HOSTNAME to the full public URL or fix KeycloakPublicIssuer.");
        }

        return endpoints;
    }

    /// <inheritdoc />
    public async Task<string> GetJwksJsonAsync(CancellationToken cancellationToken)
    {
        var endpoints = await GetTrustedAsync(cancellationToken).ConfigureAwait(false);
        using var cts = HttpHelpers.WithTimeout(cancellationToken);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var response = await client.GetAsync(endpoints.JwksUri, cts.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new KeycloakApiException($"JWKS fetch failed with HTTP {(int)response.StatusCode}.", (int)response.StatusCode, body);
        }

        return body;
    }

    private async Task<OidcEndpoints> FetchAsync(PluginConfiguration config, string fingerprint, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) || string.IsNullOrWhiteSpace(config.Realm))
        {
            throw new OidcConfigurationException("Keycloak Public URL and Realm must be configured.");
        }

        var publicBase = HttpHelpers.TrimSlash(config.KeycloakPublicUrl);
        var internalBase = HttpHelpers.TrimSlash(config.KeycloakInternalUrl);
        var backChannel = BackChannelBase(config);
        var realmPath = "/realms/" + Uri.EscapeDataString(config.Realm.Trim());
        var discoveryUrl = backChannel + realmPath + "/.well-known/openid-configuration";

        // Discovery itself must not be cancelled by the first caller's token: other callers share it.
        using var cts = HttpHelpers.WithTimeout(CancellationToken.None);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var response = await client.GetAsync(discoveryUrl, cts.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new KeycloakApiException($"OIDC discovery at {discoveryUrl} failed with HTTP {(int)response.StatusCode}.", (int)response.StatusCode, body);
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        string Read(string name) => root.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? string.Empty : string.Empty;

        var rewrite = !string.IsNullOrEmpty(internalBase);
        var endpoints = new OidcEndpoints
        {
            DiscoveryUrl = discoveryUrl,
            Issuer = HttpHelpers.TrimSlash(Read("issuer")),
            ExpectedIssuer = ExpectedIssuer(config),
            TokenEndpoint = RewriteToBackChannel(Read("token_endpoint"), publicBase, internalBase),
            JwksUri = RewriteToBackChannel(Read("jwks_uri"), publicBase, internalBase),
            EndSessionEndpoint = RewriteToBackChannel(Read("end_session_endpoint"), publicBase, internalBase),
            RealmBaseUrl = backChannel + realmPath,
            AdminRealmBaseUrl = backChannel + "/admin" + realmPath,
            RewrittenToInternal = rewrite,
            FetchedAt = _time.GetUtcNow(),
            GrantTypesSupported = root.TryGetProperty("grant_types_supported", out var grants) && grants.ValueKind == JsonValueKind.Array
                ? grants.EnumerateArray().Select(g => g.GetString() ?? string.Empty).Where(g => g.Length > 0).ToArray()
                : Array.Empty<string>()
        };

        if (string.IsNullOrEmpty(endpoints.TokenEndpoint))
        {
            endpoints.TokenEndpoint = backChannel + realmPath + "/protocol/openid-connect/token";
        }

        if (string.IsNullOrEmpty(endpoints.JwksUri))
        {
            endpoints.JwksUri = backChannel + realmPath + "/protocol/openid-connect/certs";
        }

        if (string.IsNullOrEmpty(endpoints.EndSessionEndpoint))
        {
            endpoints.EndSessionEndpoint = backChannel + realmPath + "/protocol/openid-connect/logout";
        }

        // Never follow discovery off the configured Keycloak: each back-channel endpoint must stay on the
        // configured origin and under /realms/{realm}/.
        ConstrainEndpoint("token_endpoint", Read("token_endpoint"), endpoints.TokenEndpoint, publicBase, backChannel, realmPath);
        ConstrainEndpoint("jwks_uri", Read("jwks_uri"), endpoints.JwksUri, publicBase, backChannel, realmPath);
        ConstrainEndpoint("end_session_endpoint", Read("end_session_endpoint"), endpoints.EndSessionEndpoint, publicBase, backChannel, realmPath);

        if (!endpoints.IssuerMatches)
        {
            _logger.LogWarning(
                "KeycloakSync: Keycloak advertises issuer {Issuer} but {Expected} is expected; sign-in is refused until they match.",
                endpoints.Issuer,
                endpoints.ExpectedIssuer);
        }

        lock (_sync)
        {
            if (_cachedFingerprint == fingerprint)
            {
                _cached = endpoints;
            }
        }

        _logger.LogDebug("KeycloakSync: discovery refreshed at {Time}.", endpoints.FetchedAt.ToString("O", CultureInfo.InvariantCulture));
        return endpoints;
    }
}
