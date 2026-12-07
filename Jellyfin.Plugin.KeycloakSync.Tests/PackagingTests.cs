using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

[Collection("PluginConfig")]
public sealed class PackagingTests
{
    private readonly PluginConfigFixture _pluginFixture;

    public PackagingTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
    }

    [Fact]
    public void EmbeddedResources_MatchDeclaredPluginWebPages()
    {
        var plugin = PluginConfigFixture.EnsurePlugin();
        var assembly = typeof(Plugin).Assembly;
        var resources = assembly.GetManifestResourceNames();

        Assert.Contains("Jellyfin.Plugin.KeycloakSync.Web.configPage.html", resources);
        Assert.Contains("Jellyfin.Plugin.KeycloakSync.Web.keycloak-sync-config.js", resources);

        foreach (var page in plugin.GetPages())
        {
            Assert.Contains(page.EmbeddedResourcePath, resources);
            using var stream = assembly.GetManifestResourceStream(page.EmbeddedResourcePath);
            Assert.NotNull(stream);
            Assert.True(stream!.Length > 0);
        }
    }
}
