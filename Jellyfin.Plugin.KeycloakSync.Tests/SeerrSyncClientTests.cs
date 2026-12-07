using System.Net;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class SeerrSyncClientPureTests
{
    [Theory]
    [InlineData(1, 0, true)]
    [InlineData(1, 32, true)]
    [InlineData(2, 2, true)]
    [InlineData(5, 34, true)]   // REQUEST (32) | ADMIN (2)
    [InlineData(2, 0, false)]
    [InlineData(2, 32, false)]  // REQUEST only
    [InlineData(2, 4, false)]   // bit 2 (4), not ADMIN (2)
    public void IsProtected_ChecksBothUserIdOneAndAdminBit(int id, long permissions, bool expectedProtected)
    {
        var user = new SeerrUser { Id = id, Permissions = permissions };
        Assert.Equal(expectedProtected, SeerrSyncClient.IsProtected(user));
    }

    [Theory]
    [InlineData("3.4.0", true)]
    [InlineData("3.4.5", true)]
    [InlineData("v3.5.2", true)]
    [InlineData("V3.9.0-beta.1", true)]
    [InlineData("3.4.0+build123", true)]
    [InlineData("3.3.9", false)]
    [InlineData("2.0.0", false)]
    [InlineData("4.0.0", false)]
    [InlineData("v4.1.0", false)]
    [InlineData("develop", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsTestedVersion_ValidatesThreeDotFourUpToFour(string? version, bool expected)
    {
        Assert.Equal(expected, SeerrSyncClient.IsTestedVersion(version));
    }

    [Fact]
    public void SeerrJellyfinId_FormatsAs32LowercaseHexCharsWithoutHyphens()
    {
        var guid = Guid.Parse("A1B2C3D4-E5F6-4789-ABCD-0123456789EF");
        var normalized = SeerrSyncClient.SeerrJellyfinId(guid);

        Assert.Equal(32, normalized.Length);
        Assert.Equal("a1b2c3d4e5f64789abcd0123456789ef", normalized);
        Assert.DoesNotContain("-", normalized, StringComparison.Ordinal);
    }
}

[Collection("PluginConfig")]
public sealed class SeerrSyncClientHttpTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();

    public SeerrSyncClientHttpTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Configure(c =>
        {
            c.EnableSeerrSync = true;
            c.SeerrUrl = "http://seerr:5055";
            c.SeerrDefaultPermissions = 32;
        });
    }

    private static readonly Guid Owner = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid Someone = Guid.Parse("99999999-8888-7777-6666-555555555555");

    [Fact]
    public async Task SetPermissionsAndDelete_RefuseUser1AndAdminBit_WithoutSendingMutatingRequests()
    {
        var owner = Owner.ToString("N");
        var handler = new StubHttpMessageHandler(req =>
        {
            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/user/1")
            {
                return StubHttpMessageHandler.Json(new SeerrUser { Id = 1, Permissions = 0, JellyfinUserId = owner });
            }

            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/user/2")
            {
                return StubHttpMessageHandler.Json(new SeerrUser { Id = 2, Permissions = 34, JellyfinUserId = owner });
            }

            if (req.Method == HttpMethod.Get && req.Uri.AbsolutePath == "/api/v1/user/5")
            {
                return StubHttpMessageHandler.Json(new SeerrUser { Id = 5, Permissions = 32, JellyfinUserId = owner });
            }

            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });

        var client = CreateClient(handler);

        // Never grant ADMIN bit
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(5, SeerrSyncClient.AdminPermission, Owner, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(5, 32 | SeerrSyncClient.AdminPermission, Owner, CancellationToken.None));

        // Refuse mutating or deleting user 1 (even if permissions == 0)
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(1, 0, Owner, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.DeleteAsync(1, Owner, CancellationToken.None));

        // Refuse mutating or deleting user 2 with ADMIN bit set
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(2, 0, Owner, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.DeleteAsync(2, Owner, CancellationToken.None));

        Assert.DoesNotContain(handler.Requests, r => r.Method == HttpMethod.Put || r.Method == HttpMethod.Delete);

        // Non-admin user 5 CAN be revoked and deleted
        await client.SetPermissionsAsync(5, 0, Owner, CancellationToken.None);
        await client.DeleteAsync(5, Owner, CancellationToken.None);
        Assert.Contains(handler.Requests, r => r.Method == HttpMethod.Put && r.Uri.AbsolutePath == "/api/v1/user/5");
        Assert.Contains(handler.Requests, r => r.Method == HttpMethod.Delete && r.Uri.AbsolutePath == "/api/v1/user/5");
    }

    [Fact]
    public async Task SetPermissionsAndDelete_RefuseASeerrUserNoLongerLinkedToTheExpectedJellyfinUser()
    {
        var handler = new StubHttpMessageHandler(req => req.Method == HttpMethod.Get
            ? StubHttpMessageHandler.Json(new SeerrUser { Id = 7, Permissions = 32, JellyfinUserId = Someone.ToString() })
            : new HttpResponseMessage(HttpStatusCode.NoContent));
        var client = CreateClient(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(7, 0, Owner, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.DeleteAsync(7, Owner, CancellationToken.None));
        Assert.DoesNotContain(handler.Requests, r => r.Method == HttpMethod.Put || r.Method == HttpMethod.Delete);
    }

    [Fact]
    public async Task SetPermissionsAndDelete_RefuseWhenSeerrOmitsThePermissionsValue()
    {
        var handler = new StubHttpMessageHandler(req => req.Method == HttpMethod.Get
            ? StubHttpMessageHandler.Raw("{\"id\":8,\"jellyfinUserId\":\"" + Owner.ToString("N") + "\"}")
            : new HttpResponseMessage(HttpStatusCode.NoContent));
        var client = CreateClient(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SetPermissionsAsync(8, 0, Owner, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.DeleteAsync(8, Owner, CancellationToken.None));
        Assert.DoesNotContain(handler.Requests, r => r.Method == HttpMethod.Put || r.Method == HttpMethod.Delete);
    }

    [Fact]
    public async Task FindByJellyfinIdAsync_MatchesDashedAndUndashedIdsCaseInsensitively()
    {
        var jfId = Guid.Parse("A1B2C3D4-E5F6-4789-ABCD-0123456789EF");
        var handler = new StubHttpMessageHandler(req =>
        {
            Assert.Equal("seerr-key", req.Headers["X-Api-Key"]);
            return StubHttpMessageHandler.Json(new
            {
                results = new[]
                {
                    new SeerrUser { Id = 9, Permissions = 32, JellyfinUserId = "A1B2C3D4-E5F6-4789-ABCD-0123456789EF" }
                }
            });
        });

        var client = CreateClient(handler);
        var found = await client.FindByJellyfinIdAsync(jfId, null, CancellationToken.None);

        Assert.NotNull(found);
        Assert.Equal(9, found!.Id);
    }

    private SeerrSyncClient CreateClient(StubHttpMessageHandler handler)
    {
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name == "JELLYFIN_KEYCLOAK_SEERR_API_KEY" ? "seerr-key" : null);
        return new SeerrSyncClient(new SingleClientFactory(handler), secrets, NullLogger<SeerrSyncClient>.Instance);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
