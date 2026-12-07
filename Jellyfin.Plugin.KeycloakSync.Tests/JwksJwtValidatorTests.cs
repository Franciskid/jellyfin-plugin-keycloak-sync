using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Jellyfin.Plugin.KeycloakSync.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class JwksJwtValidatorTests : IDisposable
{
    private readonly JwtTestHelper _jwt = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));

    private static JwtValidationParameters DefaultParams(string? expectedSub = null) => new()
    {
        ExpectedIssuer = "https://auth.example.com/realms/media",
        ExpectedAuthorizedParty = "jellyfin-auth",
        ExpectedType = "Bearer",
        ExpectedSubject = expectedSub,
        ClockSkew = TimeSpan.FromSeconds(60)
    };

    [Fact]
    public async Task ValidRs256Token_PassesValidation_AndExtractsClaimsAndRoles()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), realmRoles: new[] { "jellyfin-user", "seerr-user" }, aud: "account");
        payload["resource_access"] = new JsonObject
        {
            ["account"] = new JsonObject { ["roles"] = new JsonArray("view-profile") }
        };
        var token = _jwt.SignRs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams("kc-sub-1"), CancellationToken.None);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal("kc-sub-1", result.Subject);
        Assert.Equal("alice", result.PreferredUsername);
        Assert.Equal("alice@example.com", result.Email);
        Assert.Equal("RS256", result.Algorithm);
        Assert.Contains("jellyfin-user", result.RealmRoles);
        Assert.Contains("seerr-user", result.RealmRoles);
        Assert.Contains("view-profile", result.ClientRoles["account"]);
    }

    [Fact]
    public async Task ValidEs256Token_PassesValidation()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), aud: "account");
        var token = _jwt.SignEs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal("ES256", result.Algorithm);
        Assert.Equal("kc-sub-1", result.Subject);
    }

    [Fact]
    public async Task ValidPs256Token_PassesValidation()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson(includeRsa: false, includePs: true, includeEc: false));
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var token = _jwt.SignPs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow()));

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.True(result.IsValid, result.Error);
        Assert.Equal("PS256", result.Algorithm);
    }

    [Fact]
    public async Task AudAccount_AndAudArray_AreAllowed()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);

        var stringAud = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), aud: "account");
        Assert.True((await validator.ValidateAsync(_jwt.SignRs256(stringAud), DefaultParams(), CancellationToken.None)).IsValid);

        var arrayAud = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), aud: null);
        arrayAud["aud"] = new JsonArray("account", "broker");
        Assert.True((await validator.ValidateAsync(_jwt.SignRs256(arrayAud), DefaultParams(), CancellationToken.None)).IsValid);
    }

    [Fact]
    public async Task ExpiredToken_BeyondClockSkew_IsRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), expiresInSeconds: -61);
        var token = _jwt.SignRs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Contains("expired", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task FutureNbf_BeyondClockSkew_IsRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow());
        payload["nbf"] = _time.GetUtcNow().AddSeconds(120).ToUnixTimeSeconds();
        var token = _jwt.SignRs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Contains("nbf", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WrongIssuer_IsRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), iss: "https://evil.example.com/realms/media");
        var token = _jwt.SignRs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Contains("issuer", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WrongAzp_IsRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var payload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), azp: "some-other-client");
        var token = _jwt.SignRs256(payload);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Contains("azp", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WrongTyp_AndWrongSubject_AndMissingSub_AreRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);

        var wrongTyp = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), typ: "Refresh"));
        Assert.False((await validator.ValidateAsync(wrongTyp, DefaultParams(), CancellationToken.None)).IsValid);

        var wrongSub = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "other-sub"));
        Assert.False((await validator.ValidateAsync(wrongSub, DefaultParams(expectedSub: "kc-sub-1"), CancellationToken.None)).IsValid);

        var noSubPayload = JwtTestHelper.DefaultPayload(_time.GetUtcNow());
        noSubPayload.Remove("sub");
        var noSub = _jwt.SignRs256(noSubPayload);
        var noSubResult = await validator.ValidateAsync(noSub, DefaultParams(), CancellationToken.None);
        Assert.False(noSubResult.IsValid);
        Assert.Contains("sub", noSubResult.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("none", "")]
    [InlineData("none", "AAAA")]
    [InlineData("NONE", "AAAA")]
    [InlineData("HS256", "AAAA")]
    public async Task AlgNone_AndHmacAlgorithms_AreRejected(string alg, string sig)
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var token = JwtTestHelper.BuildUnsignedToken(alg, JwtTestHelper.DefaultPayload(_time.GetUtcNow()), sig);

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Equal(0, source.FetchCount);
    }

    [Fact]
    public async Task TamperedSignature_AndTamperedPayload_AreRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);

        // Tampered RS256 signature
        var rsToken = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow()));
        var rsParts = rsToken.Split('.');
        var sigBytes = JwksJwtValidator.Base64UrlDecode(rsParts[2]);
        sigBytes[0] ^= 0xFF;
        var tamperedRsSig = $"{rsParts[0]}.{rsParts[1]}.{JwtTestHelper.Base64UrlEncode(sigBytes)}";
        Assert.False((await validator.ValidateAsync(tamperedRsSig, DefaultParams(), CancellationToken.None)).IsValid);

        // Tampered ES256 signature
        var esToken = _jwt.SignEs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow()));
        var esParts = esToken.Split('.');
        var esSigBytes = JwksJwtValidator.Base64UrlDecode(esParts[2]);
        esSigBytes[^1] ^= 0x01;
        var tamperedEsSig = $"{esParts[0]}.{esParts[1]}.{JwtTestHelper.Base64UrlEncode(esSigBytes)}";
        Assert.False((await validator.ValidateAsync(tamperedEsSig, DefaultParams(), CancellationToken.None)).IsValid);

        // Tampered payload keeping original signature
        var alteredPayload = JwtTestHelper.DefaultPayload(_time.GetUtcNow(), sub: "attacker-sub");
        var tamperedPayload = $"{rsParts[0]}.{JwtTestHelper.Base64UrlEncode(Encoding.UTF8.GetBytes(alteredPayload.ToJsonString()))}.{rsParts[2]}";
        Assert.False((await validator.ValidateAsync(tamperedPayload, DefaultParams(), CancellationToken.None)).IsValid);
    }

    [Fact]
    public async Task CriticalHeaderExtension_IsRejected()
    {
        var source = new StaticJwksSource(_jwt.BuildJwksJson());
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);
        var token = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow()), extraHeader: new JsonObject { ["crit"] = new JsonArray("exp") });

        var result = await validator.ValidateAsync(token, DefaultParams(), CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.Contains("critical", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UnknownKid_RefreshesJwks_WithCooldown()
    {
        var currentJwks = _jwt.BuildJwksJson(includeRsa: false, includeEc: true);
        var source = new StaticJwksSource(() => currentJwks);
        var validator = new JwksJwtValidator(source, _time, NullLogger<JwksJwtValidator>.Instance);

        var rsaToken = _jwt.SignRs256(JwtTestHelper.DefaultPayload(_time.GetUtcNow()));
        Assert.False((await validator.ValidateAsync(rsaToken, DefaultParams(), CancellationToken.None)).IsValid);
        Assert.Equal(1, source.FetchCount);

        // Within 30s cooldown, another unknown kid must NOT trigger a second JWKS fetch
        currentJwks = _jwt.BuildJwksJson(includeRsa: true, includeEc: true);
        _time.Advance(TimeSpan.FromSeconds(10));
        Assert.False((await validator.ValidateAsync(rsaToken, DefaultParams(), CancellationToken.None)).IsValid);
        Assert.Equal(1, source.FetchCount);

        // Past the 30s cooldown, refresh occurs and token now validates
        _time.Advance(TimeSpan.FromSeconds(25));
        Assert.True((await validator.ValidateAsync(rsaToken, DefaultParams(), CancellationToken.None)).IsValid);
        Assert.Equal(2, source.FetchCount);
    }

    public void Dispose() => _jwt.Dispose();
}
