using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Model.Serialization;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

/// <summary>Deterministic fake clock for rate-limiter, JWT, webhook, suppression and sync tests.</summary>
internal sealed class FakeTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public FakeTimeProvider(DateTimeOffset? initialUtc = null)
    {
        _utcNow = initialUtc ?? new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow;

    public void Advance(TimeSpan delta) => _utcNow += delta;
}

/// <summary>Snapshot of an HTTP request captured by <see cref="StubHttpMessageHandler"/>.</summary>
internal sealed record RecordedHttpRequest(
    HttpMethod Method,
    Uri Uri,
    string? AuthorizationScheme,
    string? AuthorizationParameter,
    IReadOnlyDictionary<string, string> Headers,
    string? Body);

/// <summary>In-memory HTTP handler that records every outgoing request and delegates responses to a callback.</summary>
internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<RecordedHttpRequest, HttpResponseMessage> _responder;
    private readonly ConcurrentQueue<RecordedHttpRequest> _requests = new();

    public StubHttpMessageHandler(Func<RecordedHttpRequest, HttpResponseMessage> responder)
    {
        _responder = responder;
    }

    public IReadOnlyList<RecordedHttpRequest> Requests => _requests.ToArray();

    public int RequestCount => _requests.Count;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string? body = request.Content is null
            ? null
            : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in request.Headers)
        {
            headers[h.Key] = string.Join(", ", h.Value);
        }

        var recorded = new RecordedHttpRequest(
            request.Method,
            request.RequestUri!,
            request.Headers.Authorization?.Scheme,
            request.Headers.Authorization?.Parameter,
            headers,
            body);
        _requests.Enqueue(recorded);

        return _responder(recorded);
    }

    public static HttpResponseMessage Json(object payload, HttpStatusCode status = HttpStatusCode.OK)
        => new(status)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };

    public static HttpResponseMessage Raw(string body, HttpStatusCode status = HttpStatusCode.OK, string mediaType = "application/json")
        => new(status)
        {
            Content = new StringContent(body, Encoding.UTF8, mediaType)
        };
}

/// <summary>Returns <see cref="HttpClient"/> instances backed by one <see cref="StubHttpMessageHandler"/> without disposing it.</summary>
internal sealed class SingleClientFactory : IHttpClientFactory
{
    private readonly HttpMessageHandler _handler;

    public SingleClientFactory(HttpMessageHandler handler)
    {
        _handler = handler;
    }

    public HttpClient CreateClient(string name) => new(_handler, disposeHandler: false);
}

/// <summary>Temporary directory pair backing <see cref="KeycloakSyncPaths"/>, deleted on dispose.</summary>
internal sealed class TempPluginPaths : IDisposable
{
    public TempPluginPaths()
    {
        RootDirectory = Path.Combine(Path.GetTempPath(), "keycloaksync-tests", Guid.NewGuid().ToString("N"));
        PluginConfigurationsPath = Path.Combine(RootDirectory, "plugin-configs");
        DataDirectory = Path.Combine(RootDirectory, "keycloak-sync");
        Directory.CreateDirectory(PluginConfigurationsPath);
        Paths = new KeycloakSyncPaths(DataDirectory, PluginConfigurationsPath);
    }

    public string RootDirectory { get; }

    public string DataDirectory { get; }

    public string PluginConfigurationsPath { get; }

    public KeycloakSyncPaths Paths { get; }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(RootDirectory))
            {
                Directory.Delete(RootDirectory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

/// <summary>
/// Serializes tests that read or mutate <see cref="Plugin.Instance"/> / <see cref="Plugin.Config"/>
/// so parallel xUnit workers never race on the static singleton.
/// </summary>
[CollectionDefinition("PluginConfig", DisableParallelization = true)]
public sealed class PluginConfigCollection : ICollectionFixture<PluginConfigFixture>
{
}

/// <summary>Ensures a test <see cref="Plugin"/> instance exists and allows deterministic config resets.</summary>
public sealed class PluginConfigFixture : IDisposable
{
    private static readonly object Gate = new();
    private readonly string _tempDir;

    public PluginConfigFixture()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "keycloaksync-tests", "plugin-singleton-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        EnsurePlugin(_tempDir);
    }

    public static Plugin EnsurePlugin(string? directory = null)
    {
        lock (Gate)
        {
            if (Plugin.Instance is not null)
            {
                return Plugin.Instance;
            }

            var dir = directory ?? Path.Combine(Path.GetTempPath(), "keycloaksync-tests", "plugin-singleton");
            Directory.CreateDirectory(dir);
            var paths = new Mock<IApplicationPaths>();
            paths.SetupGet(p => p.PluginConfigurationsPath).Returns(dir);
            paths.SetupGet(p => p.PluginsPath).Returns(dir);
            paths.SetupGet(p => p.DataPath).Returns(dir);
            var xml = new Mock<IXmlSerializer>();
            xml.Setup(x => x.DeserializeFromFile(typeof(PluginConfiguration), It.IsAny<string>()))
                .Returns(() => new PluginConfiguration());
            var plugin = new Plugin(paths.Object, xml.Object);
            _ = plugin.Configuration;
            return plugin;
        }
    }

    public void Configure(Action<PluginConfiguration> mutate)
    {
        var plugin = EnsurePlugin(_tempDir);
        var fresh = new PluginConfiguration();
        mutate(fresh);
        plugin.UpdateConfiguration(fresh);
    }

    public void Reset()
    {
        var plugin = EnsurePlugin(_tempDir);
        plugin.UpdateConfiguration(new PluginConfiguration());
    }

    public void Dispose()
    {
        Reset();
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }
}

/// <summary>Static JWKS source for <see cref="JwksJwtValidator"/> tests.</summary>
internal sealed class StaticJwksSource : IJwksSource
{
    private readonly Func<string> _provider;

    public StaticJwksSource(string jwksJson)
        : this(() => jwksJson)
    {
    }

    public StaticJwksSource(Func<string> provider)
    {
        _provider = provider;
    }

    public int FetchCount { get; private set; }

    public Task<string> GetJwksJsonAsync(CancellationToken cancellationToken)
    {
        FetchCount++;
        return Task.FromResult(_provider());
    }
}

/// <summary>Helper that generates fresh RSA/ECDSA keys, builds JWKS JSON and signs compact JWS tokens.</summary>
internal sealed class JwtTestHelper : IDisposable
{
    public JwtTestHelper()
    {
        Rsa = RSA.Create(2048);
        Ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    public RSA Rsa { get; }

    public ECDsa Ec { get; }

    public string RsaKid { get; } = "rsa-key-1";

    public string PsKid { get; } = "ps-key-1";

    public string EcKid { get; } = "ec-key-1";

    public string BuildJwksJson(bool includeRsa = true, bool includePs = false, bool includeEc = true)
    {
        var keys = new JsonArray();
        if (includeRsa)
        {
            var p = Rsa.ExportParameters(false);
            keys.Add(new JsonObject
            {
                ["kid"] = RsaKid,
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["alg"] = "RS256",
                ["n"] = Base64UrlEncode(p.Modulus!),
                ["e"] = Base64UrlEncode(p.Exponent!)
            });
        }

        if (includePs)
        {
            var p = Rsa.ExportParameters(false);
            keys.Add(new JsonObject
            {
                ["kid"] = PsKid,
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["alg"] = "PS256",
                ["n"] = Base64UrlEncode(p.Modulus!),
                ["e"] = Base64UrlEncode(p.Exponent!)
            });
        }

        if (includeEc)
        {
            var p = Ec.ExportParameters(false);
            keys.Add(new JsonObject
            {
                ["kid"] = EcKid,
                ["kty"] = "EC",
                ["use"] = "sig",
                ["alg"] = "ES256",
                ["crv"] = "P-256",
                ["x"] = Base64UrlEncode(p.Q.X!),
                ["y"] = Base64UrlEncode(p.Q.Y!)
            });
        }

        return new JsonObject { ["keys"] = keys }.ToJsonString();
    }

    public string SignRs256(JsonObject payload, string? kid = null, JsonObject? extraHeader = null)
        => Sign("RS256", kid ?? RsaKid, payload, extraHeader, input => Rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    public string SignPs256(JsonObject payload, string? kid = null, JsonObject? extraHeader = null)
        => Sign("PS256", kid ?? PsKid, payload, extraHeader, input => Rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

    public string SignEs256(JsonObject payload, string? kid = null, JsonObject? extraHeader = null)
        => Sign("ES256", kid ?? EcKid, payload, extraHeader, input => Ec.SignData(input, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    public static string BuildUnsignedToken(string alg, JsonObject payload, string signatureSegment = "")
    {
        var header = new JsonObject { ["alg"] = alg, ["typ"] = "JWT" };
        var h = Base64UrlEncode(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var p = Base64UrlEncode(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        return $"{h}.{p}.{signatureSegment}";
    }

    public static JsonObject DefaultPayload(
        DateTimeOffset now,
        string iss = "https://auth.example.com/realms/media",
        string azp = "jellyfin-auth",
        string sub = "kc-sub-1",
        string username = "alice",
        string[]? realmRoles = null,
        string typ = "Bearer",
        string? aud = "account",
        int expiresInSeconds = 120)
    {
        var obj = new JsonObject
        {
            ["iss"] = iss,
            ["azp"] = azp,
            ["typ"] = typ,
            ["sub"] = sub,
            ["preferred_username"] = username,
            ["email"] = username + "@example.com",
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.AddSeconds(expiresInSeconds).ToUnixTimeSeconds(),
            ["realm_access"] = new JsonObject
            {
                ["roles"] = new JsonArray((realmRoles ?? new[] { "jellyfin-user" }).Select(r => (JsonNode)JsonValue.Create(r)!).ToArray())
            }
        };
        if (aud is not null)
        {
            obj["aud"] = aud;
        }

        return obj;
    }

    public static string Base64UrlEncode(byte[] data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Sign(string alg, string kid, JsonObject payload, JsonObject? extraHeader, Func<byte[], byte[]> signer)
    {
        var header = new JsonObject { ["alg"] = alg, ["typ"] = "JWT", ["kid"] = kid };
        if (extraHeader is not null)
        {
            foreach (var kv in extraHeader)
            {
                header[kv.Key] = kv.Value?.DeepClone();
            }
        }

        var h = Base64UrlEncode(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var p = Base64UrlEncode(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var input = Encoding.ASCII.GetBytes(h + "." + p);
        var sig = Base64UrlEncode(signer(input));
        return $"{h}.{p}.{sig}";
    }

    public void Dispose()
    {
        Rsa.Dispose();
        Ec.Dispose();
    }
}

/// <summary>Creates Jellyfin <see cref="User"/> entities for tests.</summary>
internal static class UserFactory
{
    public static User Create(
        string username,
        bool keycloakProvider = true,
        bool isAdmin = false,
        bool isDisabled = false,
        bool isHidden = false,
        Guid? id = null)
    {
        var authId = keycloakProvider
            ? KeycloakAuthenticationProvider.ProviderId
            : UserMutationService.DefaultAuthenticationProviderId;
        var resetId = keycloakProvider
            ? KeycloakPasswordResetProvider.ProviderId
            : UserMutationService.DefaultPasswordResetProviderId;
        var user = new User(username, authId, resetId)
        {
            Id = id ?? Guid.NewGuid()
        };
        user.SetPermission(PermissionKind.IsAdministrator, isAdmin);
        user.SetPermission(PermissionKind.IsDisabled, isDisabled);
        user.SetPermission(PermissionKind.IsHidden, isHidden);
        return user;
    }
}
