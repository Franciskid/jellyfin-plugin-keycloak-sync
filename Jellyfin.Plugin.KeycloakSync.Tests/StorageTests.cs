using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class StorageTests : IDisposable
{
    private readonly TempPluginPaths _paths = new();

    [Fact]
    public async Task LinkStore_PersistsAtomically_EnforcesUniqueness_AndHandlesInitialPasswordWindow()
    {
        var store = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        var now = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
        var aliceId = Guid.NewGuid();
        var bobId = Guid.NewGuid();

        await store.AddAsync(new LinkRecord
        {
            JellyfinUserId = aliceId,
            KeycloakSub = "sub-alice",
            KeycloakUsername = "alice",
            KeycloakEmail = "alice@example.com",
            LinkedAtUtc = now,
            InitialPasswordDeadlineUtc = now.AddSeconds(60)
        }, CancellationToken.None);

        // No leftover .tmp files after atomic write
        Assert.Empty(Directory.GetFiles(_paths.DataDirectory, "*.tmp"));

        // Duplicate Jellyfin id or duplicate Keycloak sub refused
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.AddAsync(new LinkRecord { JellyfinUserId = aliceId, KeycloakSub = "sub-other" }, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.AddAsync(new LinkRecord { JellyfinUserId = bobId, KeycloakSub = "sub-alice" }, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => store.AddAsync(new LinkRecord { JellyfinUserId = Guid.Empty, KeycloakSub = "sub-x" }, CancellationToken.None));

        // Identifier lookup (case-insensitive username and email)
        Assert.Equal(aliceId, store.FindByKeycloakIdentifier("ALICE")?.JellyfinUserId);
        Assert.Equal(aliceId, store.FindByKeycloakIdentifier(" Alice@Example.com ")?.JellyfinUserId);

        // Ambiguous identifier returns null
        await store.AddAsync(new LinkRecord
        {
            JellyfinUserId = bobId,
            KeycloakSub = "sub-bob",
            KeycloakUsername = "bob",
            KeycloakEmail = "alice@example.com",
            LinkedAtUtc = now.AddSeconds(1)
        }, CancellationToken.None);
        Assert.Null(store.FindByKeycloakIdentifier("alice@example.com"));

        // Single-use initial password window
        Assert.True(store.IsInitialPasswordWindowOpen(aliceId, now.AddSeconds(30)));
        Assert.False(store.IsInitialPasswordWindowOpen(aliceId, now.AddSeconds(61)));
        Assert.True(store.TryConsumeInitialPasswordWindow(aliceId, now.AddSeconds(30)));
        Assert.False(store.IsInitialPasswordWindowOpen(aliceId, now.AddSeconds(30)));
        Assert.False(store.TryConsumeInitialPasswordWindow(aliceId, now.AddSeconds(31)));

        // Update + reload durability
        Assert.True(await store.UpdateAsync(aliceId, l => l.AllowPasswordSyncToKeycloak = true, CancellationToken.None));
        Assert.False(await store.UpdateAsync(Guid.NewGuid(), _ => { }, CancellationToken.None));

        var reopened = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        Assert.Equal(2, reopened.All.Count);
        Assert.True(reopened.GetByJellyfinUserId(aliceId)!.AllowPasswordSyncToKeycloak);
        Assert.Equal("sub-alice", reopened.GetBySub("sub-alice")!.KeycloakSub);

        // Remove persists
        var removed = await reopened.RemoveAsync(bobId, CancellationToken.None);
        Assert.NotNull(removed);
        Assert.Single(new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance).All);
    }

    [Fact]
    public async Task SecretStore_EnforcesEnvPrecedence_UnixPermissions0600And0700_AndTightensLooseFiles()
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        var store = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, k => env.GetValueOrDefault(k));

        Assert.Null(store.Get(SecretKind.AuthClientSecret));
        Assert.Equal("none", store.GetStatus(SecretKind.AuthClientSecret).Source);

        // Persist to file
        await store.SetAsync(SecretKind.AuthClientSecret, "  file-secret-value  ", CancellationToken.None);
        Assert.Equal("file-secret-value", store.Get(SecretKind.AuthClientSecret));
        Assert.Equal("file", store.GetStatus(SecretKind.AuthClientSecret).Source);
        Assert.True(store.GetStatus(SecretKind.AuthClientSecret).IsSet);
        Assert.Empty(Directory.GetFiles(_paths.DataDirectory, "*.tmp"));

        // Unix 0600 file / 0700 directory permissions
        if (!OperatingSystem.IsWindows())
        {
            var fileMode = File.GetUnixFileMode(_paths.Paths.SecretsFile);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, fileMode);

            var dirMode = File.GetUnixFileMode(_paths.DataDirectory);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, dirMode);

            // Loosen file to 0644 and verify reload tightens it back to 0600
            File.SetUnixFileMode(_paths.Paths.SecretsFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            var tightened = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, _ => null);
            Assert.Equal("file-secret-value", tightened.Get(SecretKind.AuthClientSecret));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(_paths.Paths.SecretsFile));
        }

        // Environment variable takes precedence over file secret
        env[SecretStore.EnvironmentVariableFor(SecretKind.AuthClientSecret)] = "  env-override-secret  ";
        Assert.Equal("env-override-secret", store.Get(SecretKind.AuthClientSecret));
        var envStatus = store.GetStatus(SecretKind.AuthClientSecret);
        Assert.True(envStatus.IsSet);
        Assert.Equal("env", envStatus.Source);

        // Clearing env falls back to file; blank SetAsync clears file
        env.Clear();
        Assert.Equal("file-secret-value", store.Get(SecretKind.AuthClientSecret));
        await store.SetAsync(SecretKind.AuthClientSecret, "   ", CancellationToken.None);
        Assert.Null(store.Get(SecretKind.AuthClientSecret));
        Assert.Equal("none", store.GetStatus(SecretKind.AuthClientSecret).Source);
    }

    [Fact]
    public async Task SyncStateStore_PersistsAtomically_ClonesSnapshots_AndTrimsBoundedCollections()
    {
        var store = new SyncStateStore(_paths.Paths, NullLogger<SyncStateStore>.Instance);

        await store.UpdateAsync(s =>
        {
            s.PinnedIssuer = "https://auth.example.com/realms/media";
            s.AdminEventsHighWaterMs = 1700000000000L;
            for (var i = 0; i < SyncStateStore.MaxSeenEventIds + 25; i++)
            {
                s.SeenEventIds.Add("evt-" + i);
            }
        }, CancellationToken.None);

        // Deduplicated alerts
        await store.RaiseAlertAsync("warning", "Same alert", CancellationToken.None);
        await store.RaiseAlertAsync("warning", "Same alert", CancellationToken.None);
        await store.RaiseAlertAsync("critical", "Different alert", CancellationToken.None);

        var snap = await store.GetSnapshotAsync(CancellationToken.None);
        Assert.Equal("https://auth.example.com/realms/media", snap.PinnedIssuer);
        Assert.Equal(SyncStateStore.MaxSeenEventIds, snap.SeenEventIds.Count);
        Assert.Equal("evt-25", snap.SeenEventIds[0]); // oldest 25 trimmed
        Assert.Equal(2, snap.Alerts.Count);

        // Mutating snapshot does NOT mutate store
        snap.PinnedIssuer = "https://tampered";
        Assert.Equal("https://auth.example.com/realms/media", (await store.GetSnapshotAsync(CancellationToken.None)).PinnedIssuer);

        // Reload durability
        var reopened = new SyncStateStore(_paths.Paths, NullLogger<SyncStateStore>.Instance);
        var reopenedSnap = await reopened.GetSnapshotAsync(CancellationToken.None);
        Assert.Equal(1700000000000L, reopenedSnap.AdminEventsHighWaterMs);
        Assert.Equal(2, reopenedSnap.Alerts.Count);
    }

    [Fact]
    public async Task AuditLogStore_AppendsReadsNewestFirst_Filters_AndFlushesChannelOnCancel()
    {
        var store = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);

        await store.AppendAsync(new[]
        {
            new AuditEntry { TimeUtc = DateTime.UtcNow.AddSeconds(-2), Event = "auth.success", Username = "alice", Message = "Signed in" },
            new AuditEntry { TimeUtc = DateTime.UtcNow.AddSeconds(-1), Event = "auth.refused", Username = "bob", Severity = "warning", Message = "No role" }
        }, CancellationToken.None);

        // Corrupt line should be skipped gracefully
        await File.AppendAllTextAsync(_paths.Paths.AuditFile, "not-valid-json\n");

        // Queued Write() flushed when RunWriterAsync is cancelled
        store.Write("sync.done", "Reconcile complete", "info", username: "carol");
        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            await store.RunWriterAsync(cts.Token);
        }

        var all = await store.ReadRecentAsync(10, null, CancellationToken.None);
        Assert.Equal(3, all.Count);
        Assert.Equal("sync.done", all[0].Event);
        Assert.Equal("auth.refused", all[1].Event);
        Assert.Equal("auth.success", all[2].Event);

        var filtered = await store.ReadRecentAsync(10, "BOB", CancellationToken.None);
        Assert.Equal("auth.refused", Assert.Single(filtered).Event);
    }

    [Fact]
    public void AuditLogStore_WriteThrottled_LimitsRepeatsPerKey_AndCapsEachEventPerMinute()
    {
        var store = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);

        Assert.True(store.WriteThrottled("203.0.113.7", "webhook.rejected", "bad signature"));
        Assert.False(store.WriteThrottled("203.0.113.7", "webhook.rejected", "bad signature"));
        Assert.True(store.WriteThrottled("203.0.113.7", "auth.ratelimited", "other event, own key"));

        // A flood from many sources cannot exceed the per-event budget.
        var accepted = 1 + Enumerable.Range(0, 500).Count(i => store.WriteThrottled("198.51.100." + i, "webhook.rejected", "flood"));
        Assert.Equal(AuditLogStore.ThrottleBudgetPerMinute, accepted);
    }

    [Theory]
    [InlineData("keycloak", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("192.168.1.20", true)]
    [InlineData("172.20.0.5", true)]
    [InlineData("[fd00::1]", true)]
    [InlineData("auth.home.arpa", true)]
    [InlineData("auth.example.com", false)]
    [InlineData("203.0.113.10", false)]
    [InlineData("172.32.0.1", false)]
    public void HealthCheck_IsPrivateHost_ClassifiesBackChannelHosts(string host, bool expected)
        => Assert.Equal(expected, Jellyfin.Plugin.KeycloakSync.Diagnostics.HealthCheckService.IsPrivateHost(host));

    [Fact]
    public void SyncSuppressionRegistry_SuppressesUntilTtlExpires_AndSeparatesCreateFromDelete()
    {
        var time = new FakeTimeProvider();
        var registry = new SyncSuppressionRegistry(time);
        var jfId = Guid.NewGuid();
        var delId = Guid.NewGuid();

        registry.SuppressJellyfinCreate(jfId, TimeSpan.FromSeconds(30));
        registry.SuppressJellyfinCreateUsername("Alice", TimeSpan.FromSeconds(45));
        registry.SuppressJellyfinDelete(delId, TimeSpan.FromSeconds(30));
        registry.SuppressJellyfinDeleteUsername("Bob", TimeSpan.FromSeconds(45));
        registry.SuppressKeycloakUser("sub-1"); // default 2 min TTL

        // Create suppression does NOT suppress delete events, and delete suppression does NOT suppress create events.
        Assert.True(registry.IsJellyfinCreateSuppressed(jfId));
        Assert.True(registry.IsJellyfinCreateSuppressed(Guid.NewGuid(), "ALICE"));
        Assert.False(registry.IsJellyfinDeleteSuppressed(jfId, "ALICE"));

        Assert.True(registry.IsJellyfinDeleteSuppressed(delId));
        Assert.True(registry.IsJellyfinDeleteSuppressed(Guid.NewGuid(), "BOB"));
        Assert.False(registry.IsJellyfinCreateSuppressed(delId, "BOB"));

        Assert.True(registry.IsKeycloakUserSuppressed("sub-1"));

        // After 30s, id entries expire; username and kc sub remain active
        time.Advance(TimeSpan.FromSeconds(30));
        Assert.False(registry.IsJellyfinCreateSuppressed(jfId));
        Assert.True(registry.IsJellyfinCreateSuppressed(jfId, "alice"));
        Assert.False(registry.IsJellyfinDeleteSuppressed(delId));
        Assert.True(registry.IsJellyfinDeleteSuppressed(delId, "bob"));
        Assert.True(registry.IsKeycloakUserSuppressed("sub-1"));

        // After 45s total, username entries expire; kc sub still active until 120s
        time.Advance(TimeSpan.FromSeconds(15));
        Assert.False(registry.IsJellyfinCreateSuppressed(jfId, "alice"));
        Assert.False(registry.IsJellyfinDeleteSuppressed(delId, "bob"));
        Assert.True(registry.IsKeycloakUserSuppressed("sub-1"));

        // At 120s total, kc sub expires
        time.Advance(TimeSpan.FromSeconds(75));
        Assert.False(registry.IsKeycloakUserSuppressed("sub-1"));
    }

    public void Dispose() => _paths.Dispose();
}
