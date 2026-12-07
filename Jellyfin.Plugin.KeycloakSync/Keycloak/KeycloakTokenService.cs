using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>Outcome of a Resource Owner Password Credentials (Direct Access Grant) call.</summary>
public sealed class RopcResult
{
    /// <summary>Gets or sets a value indicating whether Keycloak issued tokens.</summary>
    public bool Success { get; set; }

    /// <summary>Gets or sets the access token.</summary>
    public string? AccessToken { get; set; }

    /// <summary>Gets or sets the refresh token (revoked right after validation).</summary>
    public string? RefreshToken { get; set; }

    /// <summary>Gets or sets the HTTP status.</summary>
    public int StatusCode { get; set; }

    /// <summary>Gets or sets the OAuth <c>error</c>.</summary>
    public string? Error { get; set; }

    /// <summary>Gets or sets Keycloak's raw <c>error_description</c> (e.g. <c>Account is not fully set up</c>).</summary>
    public string? ErrorDescription { get; set; }

    /// <summary>
    /// Gets or sets the exact endpoint and client the session was created with, so the logout goes to
    /// the same place even if the configuration changes in between. Never serialized.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public RopcLogoutContext? LogoutContext { get; set; }
}

/// <summary>The originating context of an ROPC session: where and as whom to end it.</summary>
public sealed class RopcLogoutContext
{
    /// <summary>Initializes a new instance of the <see cref="RopcLogoutContext"/> class.</summary>
    /// <param name="logoutEndpoint">The end-session endpoint of the discovery result the grant used.</param>
    /// <param name="clientId">The client id the grant used.</param>
    /// <param name="clientSecret">The client secret the grant used.</param>
    public RopcLogoutContext(string logoutEndpoint, string clientId, string clientSecret)
    {
        LogoutEndpoint = logoutEndpoint;
        ClientId = clientId;
        ClientSecret = clientSecret;
    }

    /// <summary>Gets the end-session endpoint.</summary>
    public string LogoutEndpoint { get; }

    /// <summary>Gets the client id.</summary>
    public string ClientId { get; }

    /// <summary>Gets the client secret.</summary>
    internal string ClientSecret { get; }

    /// <inheritdoc />
    public override string ToString() => $"RopcLogoutContext {{ LogoutEndpoint = {LogoutEndpoint}, ClientId = {ClientId}, ClientSecret = <redacted> }}";
}

/// <summary>What the bridge service account's token says about its permissions.</summary>
public sealed class BridgeTokenInfo
{
    /// <summary>Gets or sets the access token.</summary>
    public string AccessToken { get; set; } = string.Empty;

    /// <summary>Gets or sets when it expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Gets or sets the subject (<c>sub</c>) of the bridge service account, when present in the token.</summary>
    public string? Subject { get; set; }

    /// <summary>Gets or sets the <c>realm-management</c> client roles in the token.</summary>
    public IReadOnlyList<string> RealmManagementRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets the realm roles in the token.</summary>
    public IReadOnlyList<string> RealmRoles { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Talks to Keycloak's token and logout endpoints: client-credentials tokens for the bridge
/// client (cached, shared by concurrent callers), ROPC sign-in for the auth client, and refresh
/// token revocation through <c>/protocol/openid-connect/logout</c>.
/// </summary>
public sealed class KeycloakTokenService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OidcDiscoveryService _discovery;
    private readonly SecretStore _secrets;
    private readonly TimeProvider _time;
    private readonly ILogger<KeycloakTokenService> _logger;
    private readonly object _sync = new();
    private BridgeTokenInfo? _bridgeToken;
    private string? _bridgeFingerprint;
    private Task<BridgeTokenInfo>? _inflight;

    /// <summary>Initializes a new instance of the <see cref="KeycloakTokenService"/> class.</summary>
    /// <param name="httpClientFactory">HTTP client factory.</param>
    /// <param name="discovery">Discovery.</param>
    /// <param name="secrets">Secrets.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public KeycloakTokenService(IHttpClientFactory httpClientFactory, OidcDiscoveryService discovery, SecretStore secrets, TimeProvider time, ILogger<KeycloakTokenService> logger)
    {
        _httpClientFactory = httpClientFactory;
        _discovery = discovery;
        _secrets = secrets;
        _time = time;
        _logger = logger;
    }

    /// <summary>Drops the cached bridge token.</summary>
    public void Invalidate()
    {
        lock (_sync)
        {
            _bridgeToken = null;
            _bridgeFingerprint = null;
        }
    }

    /// <summary>Gets a bridge access token (client credentials), cached until 30 s before expiry.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The token.</returns>
    public async Task<string> GetBridgeAccessTokenAsync(CancellationToken cancellationToken)
        => (await GetBridgeTokenInfoAsync(false, cancellationToken).ConfigureAwait(false)).AccessToken;

    /// <summary>Gets the bridge token with its decoded permissions.</summary>
    /// <param name="forceRefresh">Bypass the cache.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The token info.</returns>
    public Task<BridgeTokenInfo> GetBridgeTokenInfoAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var secret = _secrets.Get(SecretKind.BridgeClientSecret);
        var fingerprint = string.Join('|', config.KeycloakPublicUrl, config.KeycloakInternalUrl, config.Realm, config.BridgeClientId, secret?.GetHashCode());
        lock (_sync)
        {
            if (!forceRefresh && _bridgeToken is not null && _bridgeFingerprint == fingerprint && _bridgeToken.ExpiresAt - TimeSpan.FromSeconds(30) > _time.GetUtcNow())
            {
                return Task.FromResult(_bridgeToken);
            }

            if (_inflight is { IsCompleted: false } && _bridgeFingerprint == fingerprint)
            {
                return _inflight;
            }

            _bridgeFingerprint = fingerprint;
            _inflight = FetchBridgeTokenAsync(config.BridgeClientId, secret, fingerprint);
            return _inflight;
        }
    }

    /// <summary>
    /// Calls the token endpoint with <c>grant_type=password</c> for the auth client. Never throws for
    /// a rejected credential; the raw <c>error_description</c> is returned for diagnostics.
    /// </summary>
    /// <param name="username">The Keycloak username.</param>
    /// <param name="password">The password.</param>
    /// <param name="totp">An optional one-time code (only when the TOTP-suffix option is on).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<RopcResult> PasswordGrantAsync(string username, string password, string? totp, CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var secret = _secrets.Get(SecretKind.AuthClientSecret);
        if (string.IsNullOrEmpty(secret))
        {
            return new RopcResult { Error = "not_configured", ErrorDescription = "The jellyfin-auth client secret is not set." };
        }

        var endpoints = await _discovery.GetTrustedAsync(cancellationToken).ConfigureAwait(false);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = config.AuthClientId,
            ["client_secret"] = secret,
            ["username"] = username,
            ["password"] = password
        };
        if (!string.IsNullOrEmpty(totp))
        {
            form["totp"] = totp;
        }

        using var cts = HttpHelpers.WithTimeout(cancellationToken);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var content = new FormUrlEncodedContent(form);
        using var response = await client.PostAsync(endpoints.TokenEndpoint, content, cts.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        var result = new RopcResult { StatusCode = (int)response.StatusCode };
        try
        {
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
            var root = doc.RootElement;
            result.AccessToken = ReadString(root, "access_token");
            result.RefreshToken = ReadString(root, "refresh_token");
            result.Error = ReadString(root, "error");
            result.ErrorDescription = ReadString(root, "error_description");
        }
        catch (JsonException)
        {
            result.Error = "invalid_response";
            result.ErrorDescription = HttpHelpers.Truncate(body, 200);
        }

        result.Success = response.IsSuccessStatusCode && !string.IsNullOrEmpty(result.AccessToken);
        result.LogoutContext = new RopcLogoutContext(endpoints.EndSessionEndpoint, form["client_id"], secret);
        return result;
    }

    /// <summary>
    /// Ends the Keycloak session of an ROPC result using the exact endpoint, client id and secret the
    /// grant used (never re-reading mutable configuration), with one brief retry on a transient failure
    /// (transport error, timeout or HTTP 5xx). Never throws.
    /// </summary>
    /// <param name="ropc">The grant result.</param>
    /// <param name="context">Who the session belongs to (for logs).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Whether Keycloak accepted the logout (true when there was no session).</returns>
    public async Task<bool> LogoutAsync(RopcResult ropc, string? context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ropc);
        if (string.IsNullOrEmpty(ropc.RefreshToken))
        {
            return true;
        }

        if (ropc.LogoutContext is not { } origin || string.IsNullOrEmpty(origin.LogoutEndpoint))
        {
            return await LogoutAsync(ropc.RefreshToken, context, cancellationToken).ConfigureAwait(false);
        }

        for (var attempt = 1; ; attempt++)
        {
            var outcome = await TryLogoutOnceAsync(origin, ropc.RefreshToken, context, cancellationToken).ConfigureAwait(false);
            if (outcome != LogoutOutcome.Transient || attempt >= 2)
            {
                return outcome == LogoutOutcome.Done;
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(250), _time, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }
    }

    /// <summary>Revokes a refresh token (ends the Keycloak session ROPC created). Never throws.</summary>
    /// <param name="refreshToken">The refresh token.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Whether Keycloak accepted the logout.</returns>
    public Task<bool> LogoutAsync(string? refreshToken, CancellationToken cancellationToken)
        => LogoutAsync(refreshToken, null, cancellationToken);

    /// <summary>Ends the Keycloak session behind an ROPC refresh token, logging failures with their context.</summary>
    /// <param name="refreshToken">The refresh token.</param>
    /// <param name="context">Who the session belongs to (for logs), e.g. the Jellyfin user and Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Whether Keycloak accepted the logout.</returns>
    public async Task<bool> LogoutAsync(string? refreshToken, string? context, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            return true;
        }

        try
        {
            var config = Plugin.Config;
            var endpoints = await _discovery.GetTrustedAsync(cancellationToken).ConfigureAwait(false);
            var form = new Dictionary<string, string>
            {
                ["client_id"] = config.AuthClientId,
                ["client_secret"] = _secrets.Get(SecretKind.AuthClientSecret) ?? string.Empty,
                ["refresh_token"] = refreshToken
            };

            using var cts = HttpHelpers.WithTimeout(cancellationToken, 5);
            using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
            using var content = new FormUrlEncodedContent(form);
            using var response = await client.PostAsync(endpoints.EndSessionEndpoint, content, cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                _logger.LogWarning(
                    "KeycloakSync: ROPC session logout for client {ClientId} ({Context}) returned HTTP {Status}: {Body}. The Keycloak session stays until it expires.",
                    config.AuthClientId,
                    context ?? "unknown user",
                    (int)response.StatusCode,
                    HttpHelpers.Truncate(body, 200));
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogWarning(ex, "KeycloakSync: could not end the ROPC session for client {ClientId} ({Context}); it stays until it expires.", Plugin.Config.AuthClientId, context ?? "unknown user");
            return false;
        }
    }

    private async Task<LogoutOutcome> TryLogoutOnceAsync(RopcLogoutContext origin, string refreshToken, string? context, CancellationToken cancellationToken)
    {
        try
        {
            var form = new Dictionary<string, string>
            {
                ["client_id"] = origin.ClientId,
                ["client_secret"] = origin.ClientSecret,
                ["refresh_token"] = refreshToken
            };

            using var cts = HttpHelpers.WithTimeout(cancellationToken, 5);
            using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
            using var content = new FormUrlEncodedContent(form);
            using var response = await client.PostAsync(origin.LogoutEndpoint, content, cts.Token).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return LogoutOutcome.Done;
            }

            var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            _logger.LogWarning(
                "KeycloakSync: ROPC session logout for client {ClientId} ({Context}) returned HTTP {Status}: {Body}.",
                origin.ClientId,
                context ?? "unknown user",
                (int)response.StatusCode,
                HttpHelpers.Truncate(body, 200));
            return (int)response.StatusCode >= 500 ? LogoutOutcome.Transient : LogoutOutcome.Failed;
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            _logger.LogWarning(ex, "KeycloakSync: could not end the ROPC session for client {ClientId} ({Context}).", origin.ClientId, context ?? "unknown user");
            return LogoutOutcome.Transient;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogWarning(ex, "KeycloakSync: could not end the ROPC session for client {ClientId} ({Context}); it stays until it expires.", origin.ClientId, context ?? "unknown user");
            return LogoutOutcome.Failed;
        }
    }

    private enum LogoutOutcome
    {
        Done,
        Transient,
        Failed
    }

    private static string? ReadString(JsonElement root, string name)
        => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private async Task<BridgeTokenInfo> FetchBridgeTokenAsync(string clientId, string? secret, string fingerprint)
    {
        if (string.IsNullOrEmpty(secret))
        {
            throw new OidcConfigurationException("The jellyfin-bridge client secret is not set.");
        }

        var endpoints = await _discovery.GetTrustedAsync(CancellationToken.None).ConfigureAwait(false);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret
        };

        using var cts = HttpHelpers.WithTimeout(CancellationToken.None);
        using var client = _httpClientFactory.CreateClient(HttpHelpers.ClientName);
        using var content = new FormUrlEncodedContent(form);
        using var response = await client.PostAsync(endpoints.TokenEndpoint, content, cts.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            string? description = null;
            try
            {
                using var errorDoc = JsonDocument.Parse(body);
                description = ReadString(errorDoc.RootElement, "error_description") ?? ReadString(errorDoc.RootElement, "error");
            }
            catch (JsonException)
            {
                description = HttpHelpers.Truncate(body, 200);
            }

            throw new KeycloakApiException($"Bridge client_credentials failed (HTTP {(int)response.StatusCode}): {description}", (int)response.StatusCode, body);
        }

        using var doc = JsonDocument.Parse(body);
        var accessToken = ReadString(doc.RootElement, "access_token") ?? throw new KeycloakApiException("Token response had no access_token.");
        var expiresIn = doc.RootElement.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var seconds) ? seconds : 60;

        var info = new BridgeTokenInfo { AccessToken = accessToken, ExpiresAt = _time.GetUtcNow().AddSeconds(expiresIn) };
        using (var payload = JwksJwtValidator.DecodePayloadUnverified(accessToken))
        {
            if (payload is not null)
            {
                var root = payload.RootElement;
                info.Subject = ReadString(root, "sub");
                if (root.TryGetProperty("resource_access", out var ra) && ra.ValueKind == JsonValueKind.Object
                    && ra.TryGetProperty("realm-management", out var rm) && rm.TryGetProperty("roles", out var rmRoles) && rmRoles.ValueKind == JsonValueKind.Array)
                {
                    info.RealmManagementRoles = rmRoles.EnumerateArray().Select(r => r.GetString() ?? string.Empty).Where(r => r.Length > 0).ToList();
                }

                if (root.TryGetProperty("realm_access", out var realmAccess) && realmAccess.TryGetProperty("roles", out var realmRoles) && realmRoles.ValueKind == JsonValueKind.Array)
                {
                    info.RealmRoles = realmRoles.EnumerateArray().Select(r => r.GetString() ?? string.Empty).Where(r => r.Length > 0).ToList();
                }
            }
        }

        lock (_sync)
        {
            if (_bridgeFingerprint == fingerprint)
            {
                _bridgeToken = info;
            }
        }

        return info;
    }
}
