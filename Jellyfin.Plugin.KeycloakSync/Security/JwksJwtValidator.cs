using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>What a token must satisfy.</summary>
public sealed class JwtValidationParameters
{
    /// <summary>Gets or sets the exact expected <c>iss</c>.</summary>
    public string ExpectedIssuer { get; set; } = string.Empty;

    /// <summary>Gets or sets the expected <c>azp</c> (authorized party = client id).</summary>
    public string ExpectedAuthorizedParty { get; set; } = string.Empty;

    /// <summary>Gets or sets the expected payload <c>typ</c> (Keycloak access tokens carry <c>Bearer</c>).</summary>
    public string ExpectedType { get; set; } = "Bearer";

    /// <summary>Gets or sets the expected <c>sub</c>, when known in advance.</summary>
    public string? ExpectedSubject { get; set; }

    /// <summary>Gets or sets the allowed clock skew.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(60);
}

/// <summary>Outcome of validating a token.</summary>
public sealed class JwtValidationResult
{
    /// <summary>Gets or sets a value indicating whether the token is valid.</summary>
    public bool IsValid { get; set; }

    /// <summary>Gets or sets why it is not.</summary>
    public string? Error { get; set; }

    /// <summary>Gets or sets the subject.</summary>
    public string? Subject { get; set; }

    /// <summary>Gets or sets <c>preferred_username</c>.</summary>
    public string? PreferredUsername { get; set; }

    /// <summary>Gets or sets <c>email</c>.</summary>
    public string? Email { get; set; }

    /// <summary>Gets or sets the signing algorithm.</summary>
    public string? Algorithm { get; set; }

    /// <summary>Gets or sets <c>realm_access.roles</c>.</summary>
    public IReadOnlyList<string> RealmRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets <c>resource_access.{client}.roles</c>.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> ClientRoles { get; set; } = new Dictionary<string, IReadOnlyList<string>>();

    /// <summary>Creates a failure.</summary>
    /// <param name="error">The reason.</param>
    /// <returns>The result.</returns>
    public static JwtValidationResult Fail(string error) => new() { IsValid = false, Error = error };
}

/// <summary>
/// Pure .NET JWS verifier for Keycloak access tokens: RS256/384/512, PS256/384/512 and
/// ES256/384/512 against the realm JWKS, using only <see cref="RSA"/>, <see cref="ECDsa"/> and
/// <see cref="System.Text.Json"/>. Rejects <c>alg=none</c> and every HMAC algorithm, refreshes the
/// JWKS on an unknown <c>kid</c> (with a cooldown so garbage tokens cannot hammer Keycloak), and
/// checks <c>iss</c>, <c>azp</c>, <c>typ</c>, <c>exp</c>, <c>nbf</c> and <c>sub</c>. It does not
/// require <c>aud</c>: Keycloak access tokens carry <c>aud=account</c>, not the client.
/// </summary>
public sealed class JwksJwtValidator
{
    /// <summary>Minimum time between two JWKS refreshes triggered by an unknown <c>kid</c>.</summary>
    public static readonly TimeSpan RefreshCooldown = TimeSpan.FromSeconds(30);

    /// <summary>Maximum age of the cached JWKS.</summary>
    public static readonly TimeSpan MaxKeyAge = TimeSpan.FromHours(6);

    private readonly IJwksSource _source;
    private readonly TimeProvider _time;
    private readonly ILogger<JwksJwtValidator> _logger;
    private readonly object _sync = new();
    private Dictionary<string, JsonWebKey> _keys = new(StringComparer.Ordinal);
    private DateTimeOffset _keysFetchedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastRefreshAttempt = DateTimeOffset.MinValue;
    private Task? _inflightRefresh;

    /// <summary>Initializes a new instance of the <see cref="JwksJwtValidator"/> class.</summary>
    /// <param name="source">JWKS source.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public JwksJwtValidator(IJwksSource source, TimeProvider time, ILogger<JwksJwtValidator> logger)
    {
        _source = source;
        _time = time;
        _logger = logger;
    }

    /// <summary>Drops cached keys (after a configuration change).</summary>
    public void Invalidate()
    {
        lock (_sync)
        {
            _keys = new Dictionary<string, JsonWebKey>(StringComparer.Ordinal);
            _keysFetchedAt = DateTimeOffset.MinValue;
            _lastRefreshAttempt = DateTimeOffset.MinValue;
        }
    }

    /// <summary>Gets the number of cached keys (diagnostics).</summary>
    public int CachedKeyCount
    {
        get
        {
            lock (_sync)
            {
                return _keys.Count;
            }
        }
    }

    /// <summary>Forces a JWKS refresh and returns the usable key ids (diagnostics).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Key ids with their algorithms.</returns>
    public async Task<IReadOnlyList<string>> RefreshKeysAsync(CancellationToken cancellationToken)
    {
        var json = await _source.GetJwksJsonAsync(cancellationToken).ConfigureAwait(false);
        var keys = ParseJwks(json);
        lock (_sync)
        {
            _keys = keys;
            _keysFetchedAt = _time.GetUtcNow();
        }

        return keys.Values.Select(k => $"{k.Kid} ({k.Kty}{(k.Alg is null ? string.Empty : ", " + k.Alg)})").ToList();
    }

    /// <summary>Validates a compact JWS access token.</summary>
    /// <param name="token">The token.</param>
    /// <param name="parameters">What it must satisfy.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The result; never throws for a bad token.</returns>
    public async Task<JwtValidationResult> ValidateAsync(string token, JwtValidationParameters parameters, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (string.IsNullOrWhiteSpace(token))
        {
            return JwtValidationResult.Fail("empty token");
        }

        var parts = token.Split('.');
        if (parts.Length != 3 || parts.Any(p => p.Length == 0))
        {
            return JwtValidationResult.Fail("not a compact JWS (three non-empty parts expected)");
        }

        JsonDocument header;
        JsonDocument payload;
        byte[] signature;
        try
        {
            header = JsonDocument.Parse(Base64UrlDecode(parts[0]));
            payload = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            signature = Base64UrlDecode(parts[2]);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return JwtValidationResult.Fail("malformed token: " + ex.Message);
        }

        using (header)
        using (payload)
        {
            var alg = GetString(header.RootElement, "alg");
            var kid = GetString(header.RootElement, "kid");
            if (string.IsNullOrEmpty(alg) || string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase))
            {
                return JwtValidationResult.Fail("unsigned token (alg=none) refused");
            }

            if (!IsSupportedAlgorithm(alg))
            {
                return JwtValidationResult.Fail($"algorithm '{alg}' is not allowed");
            }

            if (header.RootElement.TryGetProperty("crit", out _))
            {
                return JwtValidationResult.Fail("critical header extensions are not supported");
            }

            var key = await ResolveKeyAsync(kid, alg, cancellationToken).ConfigureAwait(false);
            if (key is null)
            {
                return JwtValidationResult.Fail($"no JWKS key matches kid '{kid}' and alg '{alg}'");
            }

            var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            bool verified;
            try
            {
                verified = VerifySignature(alg, key, signingInput, signature);
            }
            catch (CryptographicException ex)
            {
                return JwtValidationResult.Fail("signature check failed: " + ex.Message);
            }

            if (!verified)
            {
                return JwtValidationResult.Fail("invalid signature");
            }

            return ValidateClaims(payload.RootElement, parameters, alg, _time.GetUtcNow());
        }
    }

    /// <summary>Checks claims of an already signature-verified payload. Exposed for tests.</summary>
    /// <param name="payload">The payload.</param>
    /// <param name="parameters">What it must satisfy.</param>
    /// <param name="alg">The algorithm used.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The result.</returns>
    internal static JwtValidationResult ValidateClaims(JsonElement payload, JwtValidationParameters parameters, string alg, DateTimeOffset now)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            return JwtValidationResult.Fail("payload is not a JSON object");
        }

        var iss = GetString(payload, "iss");
        if (string.IsNullOrEmpty(parameters.ExpectedIssuer) || !string.Equals(iss, parameters.ExpectedIssuer, StringComparison.Ordinal))
        {
            return JwtValidationResult.Fail($"issuer '{iss}' does not match '{parameters.ExpectedIssuer}'");
        }

        var azp = GetString(payload, "azp");
        if (!string.Equals(azp, parameters.ExpectedAuthorizedParty, StringComparison.Ordinal))
        {
            return JwtValidationResult.Fail($"azp '{azp}' does not match '{parameters.ExpectedAuthorizedParty}'");
        }

        var typ = GetString(payload, "typ");
        if (!string.IsNullOrEmpty(parameters.ExpectedType) && !string.Equals(typ, parameters.ExpectedType, StringComparison.OrdinalIgnoreCase))
        {
            return JwtValidationResult.Fail($"token type '{typ}' is not '{parameters.ExpectedType}'");
        }

        if (!TryGetEpoch(payload, "exp", out var exp))
        {
            return JwtValidationResult.Fail("token has no exp");
        }

        if (now - parameters.ClockSkew >= DateTimeOffset.FromUnixTimeSeconds(exp))
        {
            return JwtValidationResult.Fail("token expired");
        }

        if (TryGetEpoch(payload, "nbf", out var nbf) && now + parameters.ClockSkew < DateTimeOffset.FromUnixTimeSeconds(nbf))
        {
            return JwtValidationResult.Fail("token not valid yet (nbf)");
        }

        var sub = GetString(payload, "sub");
        if (string.IsNullOrEmpty(sub))
        {
            return JwtValidationResult.Fail("token has no sub (on Keycloak 25+, make sure the 'basic' client scope is assigned to the client)");
        }

        if (!string.IsNullOrEmpty(parameters.ExpectedSubject) && !string.Equals(sub, parameters.ExpectedSubject, StringComparison.Ordinal))
        {
            return JwtValidationResult.Fail("token subject does not match the linked Keycloak user");
        }

        var realmRoles = new List<string>();
        if (payload.TryGetProperty("realm_access", out var realmAccess) && realmAccess.ValueKind == JsonValueKind.Object
            && realmAccess.TryGetProperty("roles", out var roles) && roles.ValueKind == JsonValueKind.Array)
        {
            realmRoles.AddRange(roles.EnumerateArray().Where(r => r.ValueKind == JsonValueKind.String).Select(r => r.GetString()!));
        }

        var clientRoles = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        if (payload.TryGetProperty("resource_access", out var resourceAccess) && resourceAccess.ValueKind == JsonValueKind.Object)
        {
            foreach (var client in resourceAccess.EnumerateObject())
            {
                if (client.Value.ValueKind == JsonValueKind.Object && client.Value.TryGetProperty("roles", out var cr) && cr.ValueKind == JsonValueKind.Array)
                {
                    clientRoles[client.Name] = cr.EnumerateArray().Where(r => r.ValueKind == JsonValueKind.String).Select(r => r.GetString()!).ToList();
                }
            }
        }

        return new JwtValidationResult
        {
            IsValid = true,
            Subject = sub,
            PreferredUsername = GetString(payload, "preferred_username"),
            Email = GetString(payload, "email"),
            Algorithm = alg,
            RealmRoles = realmRoles,
            ClientRoles = clientRoles
        };
    }

    /// <summary>
    /// Decodes the payload of a token WITHOUT verifying it. Only for tokens the plugin just received
    /// directly from Keycloak's token endpoint over its own connection (diagnostics).
    /// </summary>
    /// <param name="token">The token.</param>
    /// <returns>The payload, or null.</returns>
    internal static JsonDocument? DecodePayloadUnverified(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            return JsonDocument.Parse(Base64UrlDecode(parts[1]));
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Base64url decoding (RFC 7515 appendix C).</summary>
    /// <param name="input">The input.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 0:
                break;
            case 2:
                s += "==";
                break;
            case 3:
                s += "=";
                break;
            default:
                throw new FormatException("Illegal base64url string.");
        }

        return Convert.FromBase64String(s);
    }

    /// <summary>Parses a JWKS document, keeping only signing keys.</summary>
    /// <param name="json">The JWKS.</param>
    /// <returns>Keys by kid.</returns>
    internal static Dictionary<string, JsonWebKey> ParseJwks(string json)
    {
        var result = new Dictionary<string, JsonWebKey>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array)
        {
            return result;
        }

        foreach (var k in keys.EnumerateArray())
        {
            var key = new JsonWebKey
            {
                Kid = GetString(k, "kid") ?? string.Empty,
                Kty = GetString(k, "kty") ?? string.Empty,
                Alg = GetString(k, "alg"),
                Use = GetString(k, "use"),
                N = GetString(k, "n"),
                E = GetString(k, "e"),
                Crv = GetString(k, "crv"),
                X = GetString(k, "x"),
                Y = GetString(k, "y")
            };

            if (string.Equals(key.Use, "enc", StringComparison.Ordinal) || key.Kid.Length == 0)
            {
                continue;
            }

            result.TryAdd(key.Kid, key);
        }

        return result;
    }

    private static bool IsSupportedAlgorithm(string alg) => alg is "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512" or "ES256" or "ES384" or "ES512";

    private static bool VerifySignature(string alg, JsonWebKey key, byte[] signingInput, byte[] signature)
    {
        var hash = alg[2..] switch
        {
            "256" => HashAlgorithmName.SHA256,
            "384" => HashAlgorithmName.SHA384,
            "512" => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("unsupported hash")
        };

        if (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal))
        {
            if (!string.Equals(key.Kty, "RSA", StringComparison.Ordinal) || key.N is null || key.E is null)
            {
                return false;
            }

            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = Base64UrlDecode(key.N), Exponent = Base64UrlDecode(key.E) });
            if (rsa.KeySize < 2048)
            {
                return false;
            }

            var padding = alg[0] == 'R' ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
            return rsa.VerifyData(signingInput, signature, hash, padding);
        }

        if (alg.StartsWith("ES", StringComparison.Ordinal))
        {
            var (curve, expectedCrv) = alg switch
            {
                "ES256" => (ECCurve.NamedCurves.nistP256, "P-256"),
                "ES384" => (ECCurve.NamedCurves.nistP384, "P-384"),
                _ => (ECCurve.NamedCurves.nistP521, "P-521")
            };

            if (!string.Equals(key.Kty, "EC", StringComparison.Ordinal) || !string.Equals(key.Crv, expectedCrv, StringComparison.Ordinal) || key.X is null || key.Y is null)
            {
                return false;
            }

            using var ecdsa = ECDsa.Create(new ECParameters
            {
                Curve = curve,
                Q = new ECPoint { X = Base64UrlDecode(key.X), Y = Base64UrlDecode(key.Y) }
            });

            // JWS ECDSA signatures are the raw R||S concatenation, not DER.
            return ecdsa.VerifyData(signingInput, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        return false;
    }

    private static string? GetString(JsonElement element, string name)
        => element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private static bool TryGetEpoch(JsonElement element, string name, out long value)
    {
        value = 0;
        if (!element.TryGetProperty(name, out var p))
        {
            return false;
        }

        if (p.ValueKind == JsonValueKind.Number)
        {
            if (p.TryGetInt64(out value))
            {
                return true;
            }

            if (p.TryGetDouble(out var d))
            {
                value = (long)d;
                return true;
            }
        }

        return false;
    }

    private async Task<JsonWebKey?> ResolveKeyAsync(string? kid, string alg, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        Task? refresh = null;
        lock (_sync)
        {
            var stale = now - _keysFetchedAt > MaxKeyAge;
            var found = FindKey(kid, alg);
            if (found is not null && !stale)
            {
                return found;
            }

            if (_inflightRefresh is { IsCompleted: false })
            {
                refresh = _inflightRefresh;
            }
            else if (stale || now - _lastRefreshAttempt >= RefreshCooldown)
            {
                _lastRefreshAttempt = now;
                refresh = _inflightRefresh = RefreshCoreAsync();
            }
            else
            {
                return found;
            }
        }

        try
        {
            await refresh!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "KeycloakSync: JWKS refresh failed.");
        }

        lock (_sync)
        {
            return FindKey(kid, alg);
        }
    }

    private async Task RefreshCoreAsync()
    {
        var json = await _source.GetJwksJsonAsync(CancellationToken.None).ConfigureAwait(false);
        var keys = ParseJwks(json);
        lock (_sync)
        {
            _keys = keys;
            _keysFetchedAt = _time.GetUtcNow();
        }
    }

    private JsonWebKey? FindKey(string? kid, string alg)
    {
        if (!string.IsNullOrEmpty(kid))
        {
            return _keys.TryGetValue(kid, out var byKid) && KeyFits(byKid, alg) ? byKid : null;
        }

        // No kid: only accept when exactly one key fits, never guess between several.
        var candidates = _keys.Values.Where(k => KeyFits(k, alg)).Take(2).ToList();
        return candidates.Count == 1 ? candidates[0] : null;
    }

    private static bool KeyFits(JsonWebKey key, string alg)
    {
        if (key.Alg is not null && !string.Equals(key.Alg, alg, StringComparison.Ordinal))
        {
            return false;
        }

        return alg[0] == 'E' ? key.Kty == "EC" : key.Kty == "RSA";
    }

    /// <summary>One JSON Web Key.</summary>
    internal sealed class JsonWebKey
    {
        public string Kid { get; set; } = string.Empty;

        public string Kty { get; set; } = string.Empty;

        public string? Alg { get; set; }

        public string? Use { get; set; }

        public string? N { get; set; }

        public string? E { get; set; }

        public string? Crv { get; set; }

        public string? X { get; set; }

        public string? Y { get; set; }
    }
}
