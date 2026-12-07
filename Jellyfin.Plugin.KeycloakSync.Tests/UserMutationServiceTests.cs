using System.Net;
using Jellyfin.Data;
using Jellyfin.Data.Queries;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Entities.Security;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Devices;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Querying;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

/// <summary>
/// Locked user mutations against a fake "database" that behaves like Jellyfin's: <c>GetUserById</c>
/// returns a fresh copy, <c>UpdateUserAsync</c> writes every column of the given entity, and
/// <c>ChangePassword</c> rewrites the stored hash on its own copy.
/// </summary>
[Collection("PluginConfig")]
public sealed class UserMutationServiceTests : IDisposable
{
    private const string OldLocalHash = "$PBKDF2-SHA512$iterations=210000$OLD$PRE-MIGRATION-HASH";
    private const string RotatedHash = "$PBKDF2-SHA512$iterations=210000$NEW$ROTATED-BY-JELLYFIN";
    private static readonly string RealJellyfinHash = "$PBKDF2-SHA512$iterations=210000$" + new string('A', 32) + "$" + new string('B', 128);

    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _temp = new();
    private readonly FakeTimeProvider _time = new();
    private readonly string _programData;
    private readonly KeycloakSyncPaths _paths;
    private readonly Dictionary<Guid, User> _db = new();
    private readonly List<(string Op, Guid Id, string? Password, string AuthProvider, bool Disabled)> _writes = new();
    private readonly Mock<IUserManager> _users = new();
    private readonly PerUserLockRegistry _locks = new();
    private readonly LinkStore _links;
    private readonly SyncStateStore _state;
    private readonly AuditLogStore _audit;
    private StubHttpMessageHandler? _seerrHandler;

    public UserMutationServiceTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ShadowMode = false;
            c.EnableInboundSync = true;
        });
        _programData = Path.Combine(_temp.RootDirectory, "program-data");
        Directory.CreateDirectory(_programData);
        _paths = new KeycloakSyncPaths(_temp.DataDirectory, _temp.PluginConfigurationsPath, _programData);
        _links = new LinkStore(_paths, NullLogger<LinkStore>.Instance);
        _state = new SyncStateStore(_paths, NullLogger<SyncStateStore>.Instance);
        _audit = new AuditLogStore(_paths, NullLogger<AuditLogStore>.Instance);

        _users.Setup(u => u.GetUsers()).Returns(() => _db.Values.Select(Copy).ToList());
        _users.Setup(u => u.GetUserById(It.IsAny<Guid>())).Returns((Guid id) => _db.TryGetValue(id, out var row) ? Copy(row) : null);
        _users.Setup(u => u.UpdateUserAsync(It.IsAny<User>())).Returns((User u) =>
        {
            _db[u.Id] = Copy(u);
            Record("update", u);
            return Task.CompletedTask;
        });
        _users.Setup(u => u.ChangePassword(It.IsAny<Guid>(), It.IsAny<string>())).Returns((Guid id, string _) =>
        {
            _db[id].Password = RotatedHash;
            Record("change-password", _db[id]);
            return Task.CompletedTask;
        });
        _users.Setup(u => u.GetAuthenticationProviders()).Returns(Array.Empty<MediaBrowser.Model.Dto.NameIdPair>());
        _users.Setup(u => u.GetPasswordResetProviders()).Returns(Array.Empty<MediaBrowser.Model.Dto.NameIdPair>());
    }

    [Fact]
    public async Task Revert_RefetchesAfterChangePassword_AndNeverWritesTheStalePasswordBack()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true), OldLocalHash);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" }, CancellationToken.None);
        var mutations = Build();

        var result = await mutations.SwitchProviderAsync(alice.Id, toKeycloak: false, CancellationToken.None);

        Assert.True(result.Success, result.Message);
        var row = _db[alice.Id];
        Assert.Equal(RotatedHash, row.Password);
        Assert.False(row.HasPermission(PermissionKind.IsDisabled));
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, row.AuthenticationProviderId);

        // Every write after Jellyfin rotated the hash carries the rotated hash (the entity was re-read).
        var rotatedAt = _writes.FindIndex(w => w.Op == "change-password");
        Assert.True(rotatedAt > 0);
        Assert.All(_writes.Skip(rotatedAt), w => Assert.Equal(RotatedHash, w.Password));
        Assert.Contains(_writes.Skip(rotatedAt + 1), w => w.Op == "update" && !w.Disabled);
        AssertOldHashNeverLiveOnTheDefaultProvider();
        Assert.False(_links.GetByJellyfinUserId(alice.Id)!.RevertPending);
    }

    [Fact]
    public async Task Revert_OfTheLastEnabledUser_ScramblesTheOldHashInTheSameWriteAsTheProviderSwitch()
    {
        // The only other user is disabled, so alice cannot be disabled during the revert.
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true, isDisabled: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true), OldLocalHash);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" }, CancellationToken.None);

        var result = await Build().UnlinkAsync(alice.Id, CancellationToken.None);

        Assert.True(result.Success, result.Message);
        Assert.DoesNotContain(_writes, w => w.Disabled); // never disabled: it is the last enabled user
        var switchWrite = _writes.First(w => w.AuthProvider == UserMutationService.DefaultAuthenticationProviderId);
        Assert.NotEqual(OldLocalHash, switchWrite.Password);
        Assert.StartsWith("$PBKDF2-SHA512$", switchWrite.Password, StringComparison.Ordinal);
        Assert.Equal(RotatedHash, _db[alice.Id].Password);
        AssertOldHashNeverLiveOnTheDefaultProvider();
    }

    [Fact]
    public async Task Link_InvalidatesResetPinsBeforeTheSwitch_AndRefusesWhenCleanupFails()
    {
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: false));
        var bob = Seed(UserFactory.Create("bob", keycloakProvider: false));
        var alicePin = Path.Combine(_programData, "passwordreset" + Guid.NewGuid().ToString("N") + ".json");
        await File.WriteAllTextAsync(alicePin, "{\"UserName\":\"alice\",\"Pin\":\"1234\"}");
        var pinGoneAtSwitch = false;
        _users.Setup(u => u.UpdateUserAsync(It.IsAny<User>())).Returns((User u) =>
        {
            if (u.Id == alice.Id && u.AuthenticationProviderId == KeycloakAuthenticationProvider.ProviderId)
            {
                pinGoneAtSwitch = !File.Exists(alicePin);
            }

            _db[u.Id] = Copy(u);
            return Task.CompletedTask;
        });
        var mutations = Build();

        var linked = await mutations.LinkAsync(alice.Id, new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true }, false, null, CancellationToken.None);
        Assert.True(linked.Success, linked.Message);
        Assert.True(pinGoneAtSwitch);

        // An unreadable PIN file: the switch is refused, nothing changes and no link is written.
        await File.WriteAllTextAsync(Path.Combine(_programData, "passwordreset-corrupt.json"), "not json");
        var refused = await mutations.LinkAsync(bob.Id, new KeycloakUser { Id = "sub-bob", Username = "bob", Enabled = true }, false, null, CancellationToken.None);
        Assert.False(refused.Success);
        Assert.Contains("PIN", refused.Message, StringComparison.Ordinal);
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, _db[bob.Id].AuthenticationProviderId);
        Assert.Null(_links.GetByJellyfinUserId(bob.Id));
    }

    [Fact]
    public async Task Link_WhenSavingTheUserFails_LeavesNoLinkBehind()
    {
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: false), OldLocalHash);
        _users.Setup(u => u.UpdateUserAsync(It.IsAny<User>())).ThrowsAsync(new IOException("database is locked"));
        var mutations = Build();

        await Assert.ThrowsAsync<IOException>(() => mutations.LinkAsync(alice.Id, new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true }, false, null, CancellationToken.None));

        // No dangling link: inbound sync can never act on a link whose Keycloak account a caller then rolls back.
        Assert.Null(_links.GetByJellyfinUserId(alice.Id));
        Assert.Null(_links.GetBySub("sub-alice"));
        Assert.Equal(OldLocalHash, _db[alice.Id].Password);
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, _db[alice.Id].AuthenticationProviderId);
    }

    [Fact]
    public async Task Link_KeepsTheUsersOwnPassword_AndUseLocalGivesItBackInOneWrite()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: false), RealJellyfinHash);
        var mutations = Build();

        var linked = await mutations.LinkAsync(alice.Id, new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true }, false, null, CancellationToken.None);

        Assert.True(linked.Success, linked.Message);
        Assert.Contains("Seerr", linked.Message, StringComparison.Ordinal);
        Assert.Equal(KeycloakAuthenticationProvider.ProviderId, _db[alice.Id].AuthenticationProviderId);
        Assert.Equal(RealJellyfinHash, _db[alice.Id].Password);
        Assert.True(UserMutationService.HasRestorableLocalPassword(_db[alice.Id], _links.GetByJellyfinUserId(alice.Id)));

        _writes.Clear();
        var local = await mutations.SwitchProviderAsync(alice.Id, toKeycloak: false, restorePreviousPassword: true, CancellationToken.None);

        Assert.True(local.Success, local.Message);
        Assert.Contains("before linking", local.Message, StringComparison.Ordinal);
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, _db[alice.Id].AuthenticationProviderId);
        Assert.Equal(RealJellyfinHash, _db[alice.Id].Password);
        Assert.False(_db[alice.Id].HasPermission(PermissionKind.IsDisabled));
        Assert.DoesNotContain(_writes, w => w.Op == "change-password");
        Assert.Single(_writes);
        Assert.True(_links.GetByJellyfinUserId(alice.Id)!.InboundSuspended);
    }

    [Fact]
    public async Task UseLocal_NeverOffersARandomOrPluginHashBackAsThePreviousPassword()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: false), RealJellyfinHash);
        var changes = 0;
        _users.Setup(u => u.ChangePassword(It.IsAny<Guid>(), It.IsAny<string>())).Returns((Guid id, string _) =>
        {
            changes++;
            _db[id].Password = "$PBKDF2-SHA512$iterations=210000$" + new string((char)('A' + changes), 32) + "$" + new string('C', 128);
            Record("change-password", _db[id]);
            return Task.CompletedTask;
        });
        var mutations = Build();
        await mutations.LinkAsync(alice.Id, new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true }, false, null, CancellationToken.None);

        // Without the restore option: random password, as before.
        await mutations.SwitchProviderAsync(alice.Id, toKeycloak: false, restorePreviousPassword: false, CancellationToken.None);
        Assert.Equal(1, changes);
        Assert.NotEqual(RealJellyfinHash, _db[alice.Id].Password);

        // Back to Keycloak, then local again with the restore option: the random hash is recognized and rotated again.
        await mutations.SwitchProviderAsync(alice.Id, toKeycloak: true, CancellationToken.None);
        Assert.False(UserMutationService.HasRestorableLocalPassword(_db[alice.Id], _links.GetByJellyfinUserId(alice.Id)));
        var again = await mutations.SwitchProviderAsync(alice.Id, toKeycloak: false, restorePreviousPassword: true, CancellationToken.None);
        Assert.True(again.Success, again.Message);
        Assert.Equal(2, changes);
        Assert.Contains("Set a new password", again.Message, StringComparison.Ordinal);

        // A hash the plugin generated is never "the user's password".
        var unusable = UserMutationService.CreateUnusableLocalHash();
        Assert.True(UserMutationService.IsUnusableLocalHash(unusable));
        Assert.False(UserMutationService.IsUnusableLocalHash(RealJellyfinHash));
        var bob = Seed(UserFactory.Create("bob", keycloakProvider: true), unusable);
        var bobLink = new LinkRecord { JellyfinUserId = bob.Id, KeycloakSub = "sub-bob", KeycloakUsername = "bob", PreviousAuthenticationProviderId = UserMutationService.DefaultAuthenticationProviderId };
        Assert.False(UserMutationService.HasRestorableLocalPassword(bob, bobLink));
        Assert.False(UserMutationService.HasRestorableLocalPassword(alice, null));
    }

    [Fact]
    public async Task Unlink_WithRestore_KeepsTheUsersOwnPassword_AndRemovesTheLink()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: false), RealJellyfinHash);
        var mutations = Build();
        await mutations.LinkAsync(alice.Id, new KeycloakUser { Id = "sub-alice", Username = "alice", Enabled = true }, false, null, CancellationToken.None);

        var result = await mutations.UnlinkAsync(alice.Id, restorePreviousPassword: true, CancellationToken.None);

        Assert.True(result.Success, result.Message);
        Assert.Null(_links.GetByJellyfinUserId(alice.Id));
        Assert.Equal(RealJellyfinHash, _db[alice.Id].Password);
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, _db[alice.Id].AuthenticationProviderId);
        Assert.DoesNotContain(_writes, w => w.Op == "change-password");
    }

    [Fact]
    public async Task Link_AndSwitchProvider_AllowAdminOnlyWhenAnotherEnabledLocalAdminRemains()
    {
        var admin1 = Seed(UserFactory.Create("francois", keycloakProvider: false, isAdmin: true), OldLocalHash);
        var mutations = Build();

        // Only enabled local admin -> refused (break-glass required).
        var refusedAlone = await mutations.LinkAsync(admin1.Id, new KeycloakUser { Id = "sub-francois", Username = "francois", Enabled = true }, false, null, CancellationToken.None);
        Assert.False(refusedAlone.Success);
        Assert.Contains("break-glass", refusedAlone.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(_links.GetByJellyfinUserId(admin1.Id));

        // Disabled second local admin does not count as break-glass.
        var admin2 = Seed(UserFactory.Create("breakglass", keycloakProvider: false, isAdmin: true, isDisabled: true), OldLocalHash);
        var refusedDisabledSecond = await mutations.LinkAsync(admin1.Id, new KeycloakUser { Id = "sub-francois", Username = "francois", Enabled = true }, false, null, CancellationToken.None);
        Assert.False(refusedDisabledSecond.Success);

        // Enable second local admin -> linking admin1 now succeeds.
        _db[admin2.Id].SetPermission(PermissionKind.IsDisabled, false);
        var linked = await mutations.LinkAsync(admin1.Id, new KeycloakUser { Id = "sub-francois", Username = "francois", Enabled = true }, false, null, CancellationToken.None);
        Assert.True(linked.Success, linked.Message);
        Assert.Equal(KeycloakAuthenticationProvider.ProviderId, _db[admin1.Id].AuthenticationProviderId);

        // Linking admin2 must now be refused because admin1 is on Keycloak, leaving admin2 as the last local admin.
        var refusedSecond = await mutations.LinkAsync(admin2.Id, new KeycloakUser { Id = "sub-bg", Username = "breakglass", Enabled = true }, false, null, CancellationToken.None);
        Assert.False(refusedSecond.Success);
        Assert.Contains("break-glass", refusedSecond.Message, StringComparison.OrdinalIgnoreCase);

        // Automatic disable and delete still refuse linked administrators.
        Assert.False((await mutations.DisableAsync(admin1.Id, "role removed", CancellationToken.None)).Success);
        Assert.False((await mutations.DeleteAsync(admin1.Id, "kc deleted", false, CancellationToken.None)).Success);

        // Switching admin1 back to local and disabling admin2 blocks switching admin1 back to Keycloak until admin2 is re-enabled.
        Assert.True((await mutations.SwitchProviderAsync(admin1.Id, toKeycloak: false, CancellationToken.None)).Success);
        _db[admin2.Id].SetPermission(PermissionKind.IsDisabled, true);
        Assert.False((await mutations.SwitchProviderAsync(admin1.Id, toKeycloak: true, CancellationToken.None)).Success);
        _db[admin2.Id].SetPermission(PermissionKind.IsDisabled, false);
        Assert.True((await mutations.SwitchProviderAsync(admin1.Id, toKeycloak: true, CancellationToken.None)).Success);
    }

    [Fact]
    public async Task CreateLockedUser_IsDisabledWithAnUnusableHashInItsFirstWrite_AndReturnsTheFreshEntity()
    {
        _users.Setup(u => u.CreateUserAsync(It.IsAny<string>())).Returns((string name) =>
        {
            // Jellyfin creates users enabled and password-less.
            var created = UserFactory.Create(name, keycloakProvider: false);
            created.Password = null;
            _db[created.Id] = Copy(created);
            return Task.FromResult(created);
        });

        var user = await Build().CreateLockedUserAsync("newbie");

        var first = _writes.First();
        Assert.Equal("update", first.Op);
        Assert.True(first.Disabled);
        Assert.False(string.IsNullOrEmpty(first.Password));
        Assert.Equal("change-password", _writes[1].Op);
        Assert.Equal(RotatedHash, user.Password);
        Assert.True(user.HasPermission(PermissionKind.IsDisabled));
    }

    [Fact]
    public async Task LockedApply_RefusesAStalePlan_WhenARelinkOrRevertLandsBetweenPlanningAndTheLock()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true));
        var bob = Seed(UserFactory.Create("bob", keycloakProvider: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" }, CancellationToken.None);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = bob.Id, KeycloakSub = "sub-bob", KeycloakUsername = "bob" }, CancellationToken.None);
        var mutations = Build();

        // Planned against the current revisions.
        var aliceExpected = new MutationExpectation("sub-alice", _links.GetByJellyfinUserId(alice.Id)!.Revision);
        var bobExpected = new MutationExpectation("sub-bob", _links.GetByJellyfinUserId(bob.Id)!.Revision);

        // Alice: a relink to another Keycloak user happens while the apply waits for the user lock.
        var held = await _locks.AcquireAsync(alice.Id, CancellationToken.None);
        var pending = mutations.DisableAsync(alice.Id, "role removed", aliceExpected, CancellationToken.None);
        await Task.Delay(50);
        Assert.False(pending.IsCompleted);
        await _links.RemoveAsync(alice.Id, CancellationToken.None);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-someone-else", KeycloakUsername = "alice" }, CancellationToken.None);
        held.Dispose();

        var aliceOutcome = await pending;
        Assert.False(aliceOutcome.Success);
        Assert.True(aliceOutcome.Stale);
        Assert.False(_db[alice.Id].HasPermission(PermissionKind.IsDisabled));

        // Bob: a revert to local sign-in (new revision, other provider) before the locked delete.
        await mutations.SwitchProviderAsync(bob.Id, toKeycloak: false, CancellationToken.None);
        _writes.Clear();
        var bobOutcome = await mutations.DeleteAsync(bob.Id, "confirmed deletion", false, bobExpected, CancellationToken.None);
        Assert.True(bobOutcome.Stale);
        Assert.True(_db.ContainsKey(bob.Id));
        Assert.Empty(_writes);
        _users.Verify(u => u.DeleteUserAsync(It.IsAny<Guid>()), Times.Never);

        // An administrator promotion is refused under the lock too.
        var carol = Seed(UserFactory.Create("carol", keycloakProvider: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = carol.Id, KeycloakSub = "sub-carol", KeycloakUsername = "carol" }, CancellationToken.None);
        var carolExpected = new MutationExpectation("sub-carol", _links.GetByJellyfinUserId(carol.Id)!.Revision);
        _db[carol.Id].SetPermission(PermissionKind.IsAdministrator, true);
        Assert.True((await mutations.DisableAsync(carol.Id, "role removed", carolExpected, CancellationToken.None)).Stale);

        // A plan that is still current applies normally.
        var dave = Seed(UserFactory.Create("dave", keycloakProvider: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = dave.Id, KeycloakSub = "sub-dave", KeycloakUsername = "dave" }, CancellationToken.None);
        var daveExpected = new MutationExpectation("sub-dave", _links.GetByJellyfinUserId(dave.Id)!.Revision);
        Assert.True((await mutations.DisableAsync(dave.Id, "role removed", daveExpected, CancellationToken.None)).Success);
        Assert.True(_db[dave.Id].HasPermission(PermissionKind.IsDisabled));
    }

    [Fact]
    public async Task Delete_PersistsTheSeerrCleanupIntentBeforeTheJellyfinDelete()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ShadowMode = false;
            c.EnableInboundSync = true;
            c.EnableSeerrSync = true;
            c.SeerrUrl = "http://seerr:5055";
        });
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true, isDisabled: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", SeerrUserId = 7 }, CancellationToken.None);
        var intentPersistedFirst = false;
        _users.Setup(u => u.DeleteUserAsync(alice.Id)).Returns(async () =>
        {
            intentPersistedFirst = (await _state.GetSnapshotAsync(CancellationToken.None)).PendingSeerrCleanups.Any(p => p.JellyfinUserId == alice.Id && p.SeerrUserId == 7);
            _db.Remove(alice.Id);
        });

        var outcome = await Build(seerr: true).DeleteAsync(alice.Id, "confirmed deletion", true, CancellationToken.None);

        Assert.True(outcome.Success, outcome.Message);
        Assert.True(intentPersistedFirst);

        // Seerr is down: the intent stays queued (one failed attempt) for a later, breaker-gated retry.
        Assert.True(_seerrHandler!.RequestCount > 0);
        var pending = Assert.Single((await _state.GetSnapshotAsync(CancellationToken.None)).PendingSeerrCleanups);
        Assert.Equal(1, pending.Attempts);
    }

    [Fact]
    public async Task RetryPendingSeerrCleanups_DoesNothingInShadowMode()
    {
        _pluginFixture.Configure(c =>
        {
            c.ShadowMode = true;
            c.EnableSeerrSync = true;
            c.SeerrUrl = "http://seerr:5055";
        });
        await _state.UpdateAsync(s => s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = Guid.NewGuid(), Username = "gone" }), CancellationToken.None);

        var done = await Build(seerr: true).RetryPendingSeerrCleanupsAsync(null, CancellationToken.None);

        Assert.Empty(done);
        Assert.Equal(0, _seerrHandler!.RequestCount);
    }

    [Fact]
    public async Task Delete_IsRefusedWithoutADurableSeerrIntent_AndAStalePendingCleanupNeverDeletesALiveUsersSeerrAccount()
    {
        ConfigureSeerr();
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true, isDisabled: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", SeerrUserId = 7 }, CancellationToken.None);

        // (a) sync-state.json is unreadable: the intent cannot be persisted, so the Jellyfin user is NOT deleted.
        var corruptPaths = new KeycloakSyncPaths(Path.Combine(_temp.RootDirectory, "corrupt-data"), _temp.PluginConfigurationsPath, _programData);
        Directory.CreateDirectory(Path.GetDirectoryName(corruptPaths.SyncStateFile)!);
        await File.WriteAllTextAsync(corruptPaths.SyncStateFile, "{ not json");
        var corruptState = new SyncStateStore(corruptPaths, NullLogger<SyncStateStore>.Instance);
        Assert.NotNull(corruptState.LoadError);

        var refused = await Build(seerr: true, state: corruptState).DeleteAsync(alice.Id, "confirmed deletion", true, CancellationToken.None);

        Assert.False(refused.Success);
        Assert.Contains("Seerr cleanup intent", refused.Message, StringComparison.Ordinal);
        _users.Verify(u => u.DeleteUserAsync(It.IsAny<Guid>()), Times.Never);
        Assert.True(_db.ContainsKey(alice.Id));
        Assert.NotNull(_links.GetByJellyfinUserId(alice.Id));
        Assert.Equal(0, _seerrHandler!.RequestCount);

        // (b) A pending cleanup whose Jellyfin delete never ran (the user still exists): Seerr is never
        // called, the stale intent is dropped and the refusal is audited.
        await _state.UpdateAsync(s => s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = alice.Id, SeerrUserId = 7, Username = "alice", QueuedUtc = DateTime.UtcNow }), CancellationToken.None);

        var done = await Build(seerr: true).RetryPendingSeerrCleanupsAsync(null, CancellationToken.None);

        Assert.Empty(done);
        Assert.Equal(0, _seerrHandler!.RequestCount);
        Assert.Empty((await _state.GetSnapshotAsync(CancellationToken.None)).PendingSeerrCleanups);
        Assert.True(_db.ContainsKey(alice.Id));
        using (var flushCts = new CancellationTokenSource())
        {
            flushCts.Cancel();
            await _audit.RunWriterAsync(flushCts.Token);
        }

        var audit = await _audit.ReadRecentAsync(50, null, CancellationToken.None);
        Assert.Contains(audit, e => e.Event == "seerr.cleanup_refused");
    }

    [Fact]
    public async Task DirectSeerrDelete_RevalidatesUnderTheLock_AndARelinkOrRevertRefusesItWithoutCallingSeerr()
    {
        ConfigureSeerr();
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true));
        var bob = Seed(UserFactory.Create("bob", keycloakProvider: true));
        var carol = Seed(UserFactory.Create("carol", keycloakProvider: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", SeerrUserId = 7 }, CancellationToken.None);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = bob.Id, KeycloakSub = "sub-bob", KeycloakUsername = "bob", SeerrUserId = 8 }, CancellationToken.None);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = carol.Id, KeycloakSub = "sub-carol", KeycloakUsername = "carol", SeerrUserId = 9 }, CancellationToken.None);
        var mutations = Build(seerr: true);
        var aliceExpected = new MutationExpectation("sub-alice", _links.GetByJellyfinUserId(alice.Id)!.Revision);
        var bobExpected = new MutationExpectation("sub-bob", _links.GetByJellyfinUserId(bob.Id)!.Revision);
        var carolExpected = new MutationExpectation("sub-carol", _links.GetByJellyfinUserId(carol.Id)!.Revision);

        // Alice: relinked to another Keycloak user while the delete waits for the user lock.
        var held = await _locks.AcquireAsync(alice.Id, CancellationToken.None);
        var pending = mutations.DeleteSeerrUserAsync(alice.Id, "Seerr role removed", aliceExpected, CancellationToken.None);
        await Task.Delay(50);
        Assert.False(pending.IsCompleted);
        await _links.RemoveAsync(alice.Id, CancellationToken.None);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-someone-else", KeycloakUsername = "alice", SeerrUserId = 7 }, CancellationToken.None);
        held.Dispose();

        var aliceOutcome = await pending;
        Assert.True(aliceOutcome.Stale, aliceOutcome.Message);
        Assert.Equal(0, _seerrHandler!.RequestCount);

        // Bob: reverted to local sign-in between planning and execution.
        Assert.True((await mutations.SwitchProviderAsync(bob.Id, toKeycloak: false, CancellationToken.None)).Success);
        var bobOutcome = await mutations.DeleteSeerrUserAsync(bob.Id, "Seerr role removed", bobExpected, CancellationToken.None);
        Assert.True(bobOutcome.Stale, bobOutcome.Message);
        Assert.Equal(0, _seerrHandler!.RequestCount);

        // Carol: still current, so Seerr is actually contacted (it is down here, so the call fails).
        await Assert.ThrowsAnyAsync<Exception>(() => mutations.DeleteSeerrUserAsync(carol.Id, "Seerr role removed", carolExpected, CancellationToken.None));
        Assert.True(_seerrHandler!.RequestCount > 0);
    }

    [Fact]
    public async Task Revert_AnUnreadablePinFile_BlocksTheRevertBeforeAnyProviderSwitchOrUserWrite()
    {
        Seed(UserFactory.Create("admin", keycloakProvider: false, isAdmin: true));
        var alice = Seed(UserFactory.Create("alice", keycloakProvider: true), OldLocalHash);
        await _links.AddAsync(new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" }, CancellationToken.None);
        var revision = _links.GetByJellyfinUserId(alice.Id)!.Revision;
        await File.WriteAllTextAsync(Path.Combine(_programData, "passwordreset-corrupt.json"), "not json");
        var mutations = Build();

        var switched = await mutations.SwitchProviderAsync(alice.Id, toKeycloak: false, CancellationToken.None);
        Assert.False(switched.Success);
        Assert.Contains("PIN", switched.Message, StringComparison.Ordinal);

        var unlinked = await mutations.UnlinkAsync(alice.Id, CancellationToken.None);
        Assert.False(unlinked.Success);
        Assert.Contains("PIN", unlinked.Message, StringComparison.Ordinal);

        var all = await mutations.RevertAllToLocalAsync(CancellationToken.None);
        Assert.Empty(all.Reverted);
        Assert.Contains(all.Failed, f => f.Contains("alice", StringComparison.Ordinal) && f.Contains("PIN", StringComparison.Ordinal));

        // Nothing was written: same provider, same hash, still enabled, link untouched.
        Assert.Empty(_writes);
        _users.Verify(u => u.ChangePassword(It.IsAny<Guid>(), It.IsAny<string>()), Times.Never);
        var row = _db[alice.Id];
        Assert.Equal(KeycloakAuthenticationProvider.ProviderId, row.AuthenticationProviderId);
        Assert.Equal(KeycloakPasswordResetProvider.ProviderId, row.PasswordResetProviderId);
        Assert.Equal(OldLocalHash, row.Password);
        Assert.False(row.HasPermission(PermissionKind.IsDisabled));
        var link = _links.GetByJellyfinUserId(alice.Id)!;
        Assert.Equal(revision, link.Revision);
        Assert.False(link.RevertPending);
        Assert.False(link.InboundSuspended);
    }

    [Fact]
    public async Task CreateKeycloakAccountForExistingUser_CreatesAndLinksKeepingJellyfinUser_AndRollsBackOnlyKeycloakOnLinkFailure()
    {
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.OutboundMode = OutboundMutationMode.GuardSpi;
            c.ManagedGroupName = "jellyfin-managed";
            c.JellyfinUserRole = "jellyfin-user";
            c.SeerrUserRole = "seerr-user";
        });

        var maman = Seed(UserFactory.Create("maman", keycloakProvider: false), OldLocalHash);
        var papa = Seed(UserFactory.Create("papa", keycloakProvider: false), OldLocalHash);
        var deletedSubs = new List<string>();
        var createdCount = 0;

        var handler = new StubHttpMessageHandler(req =>
        {
            var path = req.Uri.AbsolutePath;
            var query = req.Uri.Query;
            if (path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new
                {
                    issuer = "https://auth.example.com/realms/media",
                    token_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/token",
                    jwks_uri = "https://auth.example.com/realms/media/protocol/openid-connect/certs",
                    end_session_endpoint = "https://auth.example.com/realms/media/protocol/openid-connect/logout"
                });
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new { access_token = "a.b.c", expires_in = 300 });
            }

            if (path.EndsWith("/media-bridge/health", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new
                {
                    status = "ok",
                    version = "1.0.0",
                    realm = "media",
                    realmId = "realm-uuid-1",
                    clientId = "jellyfin-bridge",
                    managedGroup = "jellyfin-managed",
                    managedGroupExists = true,
                    allowedGroups = new[] { "/jellyfin-managed" },
                    allowedRoles = new[] { "jellyfin-user", "seerr-user" },
                    listenerEnabled = true,
                    adminEventsEnabled = true,
                    webhookConfigured = true
                });
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/media-bridge/users", StringComparison.Ordinal))
            {
                if (query.Contains("username=taken", StringComparison.OrdinalIgnoreCase))
                {
                    return StubHttpMessageHandler.Json(new
                    {
                        first = 0,
                        max = 1,
                        count = 1,
                        rawCount = 1,
                        hasMore = false,
                        users = new[]
                        {
                            new
                            {
                                sub = "sub-taken",
                                username = "taken",
                                enabled = true,
                                emailVerified = false,
                                federated = false,
                                requiredActions = Array.Empty<string>(),
                                inManagedGroup = true,
                                eligibleForJellyfinMutation = true,
                                groups = new[] { "/jellyfin-managed" },
                                effectiveRealmRoles = new[] { "jellyfin-user" },
                                effectiveClientRoles = Array.Empty<string>(),
                                refusalReasons = Array.Empty<string>()
                            }
                        }
                    });
                }

                return StubHttpMessageHandler.Json(new { first = 0, max = 1, count = 0, rawCount = 0, hasMore = false, users = Array.Empty<object>() });
            }

            if (req.Method == HttpMethod.Post && path.EndsWith("/media-bridge/users", StringComparison.Ordinal))
            {
                createdCount++;
                var sub = "sub-created-" + createdCount;
                var username = createdCount == 1 ? "maman" : "papa";
                var msg = StubHttpMessageHandler.Json(new
                {
                    sub,
                    username,
                    enabled = true,
                    emailVerified = false,
                    federated = false,
                    requiredActions = Array.Empty<string>(),
                    inManagedGroup = true,
                    eligibleForJellyfinMutation = true,
                    passwordSetup = "password_set",
                    groups = new[] { "/jellyfin-managed" },
                    effectiveRealmRoles = new[] { "jellyfin-user" },
                    effectiveClientRoles = Array.Empty<string>(),
                    refusalReasons = Array.Empty<string>()
                }, HttpStatusCode.Created);
                msg.Headers.Location = new Uri("https://auth.example.com/realms/media/media-bridge/users/" + sub);
                return msg;
            }

            if (req.Method == HttpMethod.Delete && path.Contains("/media-bridge/users/", StringComparison.Ordinal))
            {
                deletedSubs.Add(path.Split('/').Last());
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths, NullLogger<SecretStore>.Instance, n => n == "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" ? "sec" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
        var mutations = Build();
        var seerr = new SeerrSyncClient(factory, secrets, NullLogger<SeerrSyncClient>.Instance);
        var provisioning = new MediaUserProvisioningService(_users.Object, router, evaluator, mutations, _links, seerr, new SyncSuppressionRegistry(_time), _audit, _paths, NullLogger<MediaUserProvisioningService>.Instance);

        // 1. Existing Keycloak username refused before POST.
        var dup = await provisioning.CreateKeycloakAccountForExistingUserAsync(maman.Id, new CreateMediaUserRequest { Username = "taken", Password = "StrongPassword123!" }, CancellationToken.None);
        Assert.False(dup.Success);
        Assert.Contains("already exists", dup.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, createdCount);

        // 2. Happy path: creates Keycloak account and links existing Jellyfin user 'maman'.
        var ok = await provisioning.CreateKeycloakAccountForExistingUserAsync(
            maman.Id,
            new CreateMediaUserRequest { Username = "maman", Email = "maman@example.com", FirstName = "Maman", LastName = "Family", Password = "StrongPassword123!", AllowPasswordSync = true },
            CancellationToken.None);
        Assert.True(ok.Success, ok.Message);
        Assert.Equal(maman.Id, ok.JellyfinUserId);
        Assert.Equal("sub-created-1", ok.KeycloakSub);
        Assert.Equal(KeycloakAuthenticationProvider.ProviderId, _db[maman.Id].AuthenticationProviderId);
        var link = _links.GetByJellyfinUserId(maman.Id)!;
        Assert.True(link.HasJellyfinRole);
        Assert.True(link.MediaOnly);
        Assert.True(link.AllowPasswordSyncToKeycloak);
        _users.Verify(u => u.CreateUserAsync(It.IsAny<string>()), Times.Never);
        _users.Verify(u => u.DeleteUserAsync(It.IsAny<Guid>()), Times.Never);

        // 3. Already linked -> refused without calling Keycloak.
        var alreadyLinked = await provisioning.CreateKeycloakAccountForExistingUserAsync(maman.Id, new CreateMediaUserRequest { Username = "maman2", Password = "StrongPassword123!" }, CancellationToken.None);
        Assert.False(alreadyLinked.Success);
        Assert.Equal(1, createdCount);

        // 4. Link failure (corrupt PIN file) -> rolls back ONLY the new Keycloak user; never deletes or changes existing Jellyfin user 'papa'.
        await File.WriteAllTextAsync(Path.Combine(_programData, "passwordreset-corrupt.json"), "not json");
        var rolledBack = await provisioning.CreateKeycloakAccountForExistingUserAsync(papa.Id, new CreateMediaUserRequest { Username = "papa", Password = "StrongPassword123!" }, CancellationToken.None);
        Assert.False(rolledBack.Success);
        Assert.Contains("rolled back", rolledBack.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("sub-created-2", deletedSubs);
        Assert.Equal(UserMutationService.DefaultAuthenticationProviderId, _db[papa.Id].AuthenticationProviderId);
        Assert.Null(_links.GetByJellyfinUserId(papa.Id));
        _users.Verify(u => u.DeleteUserAsync(It.IsAny<Guid>()), Times.Never);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _temp.Dispose();
    }

    private void ConfigureSeerr() => _pluginFixture.Configure(c =>
    {
        c.KeycloakPublicUrl = "https://auth.example.com";
        c.Realm = "media";
        c.ShadowMode = false;
        c.EnableInboundSync = true;
        c.EnableSeerrSync = true;
        c.SeerrUrl = "http://seerr:5055";
    });

    private static User Copy(User source)
    {
        var copy = new User(source.Username, source.AuthenticationProviderId, source.PasswordResetProviderId)
        {
            Id = source.Id,
            Password = source.Password
        };
        copy.SetPermission(PermissionKind.IsAdministrator, source.HasPermission(PermissionKind.IsAdministrator));
        copy.SetPermission(PermissionKind.IsDisabled, source.HasPermission(PermissionKind.IsDisabled));
        return copy;
    }

    private User Seed(User user, string? password = OldLocalHash)
    {
        user.Password = password;
        _db[user.Id] = Copy(user);
        return user;
    }

    private void Record(string op, User u)
        => _writes.Add((op, u.Id, u.Password, u.AuthenticationProviderId, u.HasPermission(PermissionKind.IsDisabled)));

    private void AssertOldHashNeverLiveOnTheDefaultProvider()
        => Assert.DoesNotContain(_writes, w => w.Password == OldLocalHash && w.AuthProvider == UserMutationService.DefaultAuthenticationProviderId && !w.Disabled);

    private UserMutationService Build(bool seerr = false, SyncStateStore? state = null)
    {
        _seerrHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable));
        var secrets = new SecretStore(_paths, NullLogger<SecretStore>.Instance, name => seerr && name == "JELLYFIN_KEYCLOAK_SEERR_API_KEY" ? "seerr-key" : null);
        var seerrClient = new SeerrSyncClient(new SingleClientFactory(_seerrHandler), secrets, NullLogger<SeerrSyncClient>.Instance);
        var sessions = new Mock<ISessionManager>();
        sessions.SetupGet(s => s.Sessions).Returns(Array.Empty<SessionInfo>());
        var devices = new Mock<IDeviceManager>();
        devices.Setup(d => d.GetDevices(It.IsAny<DeviceQuery>())).Returns(new QueryResult<Device>(Array.Empty<Device>()));
        return new UserMutationService(
            _users.Object,
            sessions.Object,
            devices.Object,
            _links,
            _locks,
            new SyncSuppressionRegistry(_time),
            _audit,
            seerrClient,
            state ?? _state,
            _paths,
            NullLogger<UserMutationService>.Instance);
    }
}
