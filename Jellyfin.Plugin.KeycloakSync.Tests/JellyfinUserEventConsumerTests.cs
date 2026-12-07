using Jellyfin.Data.Events.Users;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

[Collection("PluginConfig")]
public sealed class JellyfinUserEventConsumerTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();

    public JellyfinUserEventConsumerTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Reset();
    }

    [Fact]
    public void ReadShareLinksPrefix_FallsBackToDefault_WhenFileMissingOrBlankOrMalformedOrDtd()
    {
        // Missing XML -> default "share-"
        Assert.Equal("share-", JellyfinUserEventConsumer.ReadShareLinksPrefix(_paths.PluginConfigurationsPath));

        var xmlPath = Path.Combine(_paths.PluginConfigurationsPath, "Jellyfin.Plugin.ShareLinks.xml");

        // Blank element -> default "share-"
        File.WriteAllText(xmlPath, "<PluginConfiguration><GuestUsernamePrefix>   </GuestUsernamePrefix></PluginConfiguration>");
        Assert.Equal("share-", JellyfinUserEventConsumer.ReadShareLinksPrefix(_paths.PluginConfigurationsPath));

        // Malformed XML -> default "share-"
        File.WriteAllText(xmlPath, "<PluginConfiguration><Broken");
        Assert.Equal("share-", JellyfinUserEventConsumer.ReadShareLinksPrefix(_paths.PluginConfigurationsPath));

        // DTD / XXE attempt -> prohibited -> default "share-"
        File.WriteAllText(xmlPath, "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><PluginConfiguration><GuestUsernamePrefix>&xxe;</GuestUsernamePrefix></PluginConfiguration>");
        Assert.Equal("share-", JellyfinUserEventConsumer.ReadShareLinksPrefix(_paths.PluginConfigurationsPath));
    }

    [Fact]
    public void ReadShareLinksPrefix_ReadsCustomPrefixFromXml()
    {
        var xmlPath = Path.Combine(_paths.PluginConfigurationsPath, "Jellyfin.Plugin.ShareLinks.xml");
        File.WriteAllText(xmlPath, """
            <?xml version="1.0" encoding="utf-8"?>
            <PluginConfiguration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
              <GuestUsernamePrefix>  guest-link-  </GuestUsernamePrefix>
            </PluginConfiguration>
            """);

        Assert.Equal("guest-link-", JellyfinUserEventConsumer.ReadShareLinksPrefix(_paths.PluginConfigurationsPath));
    }

    [Fact]
    public void IsExcluded_FiltersShareLinksPrefix_HiddenUsers_Admins_AndConfiguredPrefixes()
    {
        _pluginFixture.Configure(c => c.ExcludedUsernamePrefixes = new[] { "bot-" });

        // Default ShareLinks prefix (case-insensitive)
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("share-abc123", keycloakProvider: false), _paths.PluginConfigurationsPath));
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("SHARE-XYZ", keycloakProvider: false), _paths.PluginConfigurationsPath));

        // Custom ShareLinks prefix from XML
        var xmlPath = Path.Combine(_paths.PluginConfigurationsPath, "Jellyfin.Plugin.ShareLinks.xml");
        File.WriteAllText(xmlPath, "<PluginConfiguration><GuestUsernamePrefix>tempguest-</GuestUsernamePrefix></PluginConfiguration>");
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("tempguest-42", keycloakProvider: false), _paths.PluginConfigurationsPath));

        // IsHidden user excluded
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("regular", keycloakProvider: false, isHidden: true), _paths.PluginConfigurationsPath));

        // IsAdministrator user excluded
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("adminuser", keycloakProvider: false, isAdmin: true), _paths.PluginConfigurationsPath));

        // Extra ExcludedUsernamePrefixes excluded
        Assert.True(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("bot-scanner", keycloakProvider: false), _paths.PluginConfigurationsPath));

        // Ordinary user is NOT excluded
        Assert.False(JellyfinUserEventConsumer.IsExcluded(UserFactory.Create("alice", keycloakProvider: false), _paths.PluginConfigurationsPath));
    }

    [Fact]
    public async Task OnEvent_CreateSuppressionDoesNotBlockImmediateDelete_AndDeleteSuppressionDoes()
    {
        var time = new FakeTimeProvider();
        var links = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        var suppression = new SyncSuppressionRegistry(time);
        var state = new SyncStateStore(_paths.Paths, NullLogger<SyncStateStore>.Instance);
        var audit = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);
        var services = new Mock<IServiceProvider>().Object;

        var alice = UserFactory.Create("alice", keycloakProvider: true);
        await links.AddAsync(new LinkRecord
        {
            JellyfinUserId = alice.Id,
            KeycloakSub = "sub-alice",
            KeycloakUsername = "alice",
            LinkedAtUtc = DateTime.UtcNow
        }, CancellationToken.None);

        // Simulate plugin-created user (create echo suppressed for 2 min).
        suppression.SuppressJellyfinCreateUsername(alice.Username);
        suppression.SuppressJellyfinCreate(alice.Id);

        // Native create hook must stay suppressed.
        _pluginFixture.Configure(c => c.EnableNativeCreateHook = true);
        var createQueue = new BackgroundWorkQueue(NullLogger<BackgroundWorkQueue>.Instance, capacity: 1);
        var createConsumer = new JellyfinUserEventConsumer(services, _paths.Paths, links, suppression, createQueue, state, audit, NullLogger<JellyfinUserEventConsumer>.Instance);
        await createConsumer.OnEvent(new UserCreatedEventArgs(alice));
        Assert.True(createQueue.TryEnqueue("probe", _ => Task.CompletedTask));

        // Immediate admin delete MUST NOT be suppressed by the create suppression.
        var deleteQueue = new BackgroundWorkQueue(NullLogger<BackgroundWorkQueue>.Instance, capacity: 1);
        var deleteConsumer = new JellyfinUserEventConsumer(services, _paths.Paths, links, suppression, deleteQueue, state, audit, NullLogger<JellyfinUserEventConsumer>.Instance);
        await deleteConsumer.OnEvent(new UserDeletedEventArgs(alice));
        Assert.False(deleteQueue.TryEnqueue("probe", _ => Task.CompletedTask));

        // Explicit delete suppression MUST suppress delete events.
        suppression.SuppressJellyfinDelete(alice.Id);
        var suppressedDeleteQueue = new BackgroundWorkQueue(NullLogger<BackgroundWorkQueue>.Instance, capacity: 1);
        var suppressedDeleteConsumer = new JellyfinUserEventConsumer(services, _paths.Paths, links, suppression, suppressedDeleteQueue, state, audit, NullLogger<JellyfinUserEventConsumer>.Instance);
        await suppressedDeleteConsumer.OnEvent(new UserDeletedEventArgs(alice));
        Assert.True(suppressedDeleteQueue.TryEnqueue("probe", _ => Task.CompletedTask));
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
