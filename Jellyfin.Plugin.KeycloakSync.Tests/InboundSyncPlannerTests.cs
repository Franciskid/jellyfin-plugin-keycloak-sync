using System.Net;
using System.Text.Json.Nodes;
using Jellyfin.Data;
using Jellyfin.Data.Queries;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Entities.Security;
using Jellyfin.Database.Implementations.Enums;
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

public sealed class InboundSyncPlannerTests
{
    private static readonly DateTime Now = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

    private static PluginConfiguration DefaultConfig() => new()
    {
        JellyfinUserRole = "jellyfin-user",
        SeerrUserRole = "seerr-user",
        NotFoundConfirmationMinutes = 5,
        EnableInboundHardDelete = true,
        DeleteGracePeriodDays = 14,
        CircuitBreakerMaxDeletesPerCycle = 1,
        CircuitBreakerMaxDisablePercent = 10,
        CircuitBreakerMinDisableCount = 2
    };

    private static UserSyncInput BaseInput(string sub = "sub-1") => new()
    {
        Link = new LinkRecord { JellyfinUserId = Guid.NewGuid(), KeycloakSub = sub, KeycloakUsername = "alice" },
        JellyfinUserExists = true,
        JellyfinUsername = "alice",
        IsAdministrator = false,
        IsDisabled = false,
        LookupStatus = KeycloakLookupStatus.Found,
        KeycloakUser = new KeycloakUser { Id = sub, Username = "alice", Enabled = true },
        HasJellyfinRole = true,
        HasSeerrRole = false,
        IssuerVerified = true
    };

    [Fact]
    public void Administrator_IsNeverDisabledOrDeleted()
    {
        var input = BaseInput();
        input.IsAdministrator = true;
        input.LookupStatus = KeycloakLookupStatus.UserNotFound;
        input.KeycloakUser = null;
        input.DeletionConfirmedByWebhook = true;

        var plan = InboundSyncPlanner.Plan(input, DefaultConfig(), Now);

        Assert.Empty(plan.Actions);
        Assert.Contains("Administrator", plan.Note!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DisabledOrRoleRemovedInKeycloak_PlansDisable_AndRestoresOnlyWhenDisabledByPlugin()
    {
        // Role removed -> Disable
        var lostRole = BaseInput();
        lostRole.HasJellyfinRole = false;
        var disablePlan = InboundSyncPlanner.Plan(lostRole, DefaultConfig(), Now);
        Assert.Equal(SyncActionKind.Disable, Assert.Single(disablePlan.Actions).Kind);

        // Role restored, DisabledByPlugin == true -> Enable
        var restoredPlugin = BaseInput();
        restoredPlugin.IsDisabled = true;
        restoredPlugin.Link.DisabledByPlugin = true;
        var enablePlan = InboundSyncPlanner.Plan(restoredPlugin, DefaultConfig(), Now);
        Assert.Equal(SyncActionKind.Enable, Assert.Single(enablePlan.Actions).Kind);

        // Role restored, manually disabled / Jellyfin lockout (DisabledByPlugin == false) -> MUST NOT Enable!
        var manualLock = BaseInput();
        manualLock.IsDisabled = true;
        manualLock.Link.DisabledByPlugin = false;
        var noOverridePlan = InboundSyncPlanner.Plan(manualLock, DefaultConfig(), Now);
        Assert.Empty(noOverridePlan.Actions);
    }

    [Fact]
    public void TwoObservation404Rule_RequiresTwoObservationsAtLeastFiveMinutesApart()
    {
        var config = DefaultConfig();

        // First 404 at T+0: recorded, NOT confirmed, no action
        var obs1Input = BaseInput();
        obs1Input.LookupStatus = KeycloakLookupStatus.UserNotFound;
        obs1Input.KeycloakUser = null;
        var plan1 = InboundSyncPlanner.Plan(obs1Input, config, Now);
        Assert.False(plan1.DeletionConfirmed);
        Assert.Empty(plan1.Actions);
        Assert.NotNull(plan1.NotFound);
        Assert.Equal(1, plan1.NotFound!.Count);
        Assert.Equal(Now, plan1.NotFound.FirstSeenUtc);

        // Second 404 at T+4m59s: Count=2 but < 5 min elapsed -> NOT confirmed, no action
        var obs2TooSoon = BaseInput();
        obs2TooSoon.LookupStatus = KeycloakLookupStatus.UserNotFound;
        obs2TooSoon.KeycloakUser = null;
        obs2TooSoon.NotFound = plan1.NotFound;
        var plan2 = InboundSyncPlanner.Plan(obs2TooSoon, config, Now.AddMinutes(4).AddSeconds(59));
        Assert.False(plan2.DeletionConfirmed);
        Assert.Empty(plan2.Actions);
        Assert.Equal(2, plan2.NotFound!.Count);

        // Observation at T+5m00s: >= 5 min after FirstSeenUtc -> confirmed, schedules delete (with 14-day grace)
        var obs3Confirmed = BaseInput();
        obs3Confirmed.LookupStatus = KeycloakLookupStatus.UserNotFound;
        obs3Confirmed.KeycloakUser = null;
        obs3Confirmed.NotFound = plan2.NotFound;
        var plan3 = InboundSyncPlanner.Plan(obs3Confirmed, config, Now.AddMinutes(5));
        Assert.True(plan3.DeletionConfirmed);
        Assert.Equal(SyncActionKind.ScheduleDelete, Assert.Single(plan3.Actions).Kind);
    }

    [Fact]
    public void UnverifiedIssuer_OrOtherNotFound_OrError_NeverConfirmsDeletion()
    {
        var config = DefaultConfig();

        var unverified = BaseInput();
        unverified.LookupStatus = KeycloakLookupStatus.UserNotFound;
        unverified.KeycloakUser = null;
        unverified.IssuerVerified = false;
        unverified.DeletionConfirmedByWebhook = true;
        var unverifiedPlan = InboundSyncPlanner.Plan(unverified, config, Now);
        Assert.False(unverifiedPlan.DeletionConfirmed);
        Assert.Empty(unverifiedPlan.Actions);

        var other404 = BaseInput();
        other404.LookupStatus = KeycloakLookupStatus.OtherNotFound;
        other404.KeycloakUser = null;
        var otherPlan = InboundSyncPlanner.Plan(other404, config, Now);
        Assert.False(otherPlan.DeletionConfirmed);
        Assert.Empty(otherPlan.Actions);
        Assert.Null(otherPlan.NotFound);
    }

    [Fact]
    public void GracePeriod14Days_HoldsDeletionUntilDueDate_AndCancelsIfUserReappears()
    {
        var config = DefaultConfig();

        // Day 13: not due yet, user is already disabled -> no action
        var day13 = BaseInput();
        day13.LookupStatus = KeycloakLookupStatus.UserNotFound;
        day13.KeycloakUser = null;
        day13.IsDisabled = true;
        day13.Link.KeycloakDeletedConfirmedUtc = Now;
        day13.Link.PendingDeleteAfterUtc = Now.AddDays(14);
        var planDay13 = InboundSyncPlanner.Plan(day13, config, Now.AddDays(13));
        Assert.Empty(planDay13.Actions);

        // Day 13, but someone re-enabled the user in Jellyfin -> re-disabled, still not deleted
        day13.IsDisabled = false;
        var planDay13ReEnabled = InboundSyncPlanner.Plan(day13, config, Now.AddDays(13));
        Assert.Equal(SyncActionKind.Disable, Assert.Single(planDay13ReEnabled.Actions).Kind);

        // Day 14: grace period elapsed -> Delete!
        day13.IsDisabled = true;
        var planDay14 = InboundSyncPlanner.Plan(day13, config, Now.AddDays(14));
        Assert.Equal(SyncActionKind.Delete, Assert.Single(planDay14.Actions).Kind);

        // With EnableInboundHardDelete = false -> never deletes even past Day 14
        var noDeleteCfg = DefaultConfig();
        noDeleteCfg.EnableInboundHardDelete = false;
        var planDisabledDelete = InboundSyncPlanner.Plan(day13, noDeleteCfg, Now.AddDays(30));
        Assert.Empty(planDisabledDelete.Actions);

        // User reappears before Day 14 -> cancels deletion and clears 404 observations
        var reappeared = BaseInput();
        reappeared.Link.KeycloakDeletedConfirmedUtc = Now;
        reappeared.Link.PendingDeleteAfterUtc = Now.AddDays(14);
        reappeared.NotFound = new NotFoundObservation { FirstSeenUtc = Now, LastSeenUtc = Now.AddMinutes(5), Count = 2 };
        var cancelPlan = InboundSyncPlanner.Plan(reappeared, config, Now.AddDays(3));
        Assert.True(cancelPlan.DeletionCancelled);
        Assert.Null(cancelPlan.NotFound);
    }

    [Fact]
    public void CircuitBreaker_TripsOnMoreThanOneDelete_OrMoreThanTenPercentDisable()
    {
        var config = DefaultConfig();

        static PlannedAction Make(SyncActionKind kind, int i) => new()
        {
            Kind = kind,
            JellyfinUserId = Guid.NewGuid(),
            KeycloakSub = $"sub-{i}",
            JellyfinUsername = $"user-{i}"
        };

        // 1 delete allowed; 2 deletes (> 1) trips!
        Assert.False(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.Delete, 1) }, linkedUserCount: 50, config, out _));
        Assert.True(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.Delete, 1), Make(SyncActionKind.Delete, 2) }, linkedUserCount: 50, config, out var delReason));
        Assert.Contains("deletions", delReason!, StringComparison.OrdinalIgnoreCase);

        // 100 linked users: 10 disables (10%) allowed; 11 disables (> 10%) trips!
        var tenDisables = Enumerable.Range(0, 10).Select(i => Make(SyncActionKind.Disable, i)).ToList();
        Assert.False(InboundSyncPlanner.ShouldTrip(tenDisables, linkedUserCount: 100, config, out _));

        var elevenDisables = Enumerable.Range(0, 11).Select(i => Make(SyncActionKind.Disable, i)).ToList();
        Assert.True(InboundSyncPlanner.ShouldTrip(elevenDisables, linkedUserCount: 100, config, out var disReason));
        Assert.Contains("disabled", disReason!, StringComparison.OrdinalIgnoreCase);

        // ScheduleDelete also counts toward the disable threshold
        var tenPlusSchedule = tenDisables.Concat(new[] { Make(SyncActionKind.ScheduleDelete, 99) }).ToList();
        Assert.True(InboundSyncPlanner.ShouldTrip(tenPlusSchedule, linkedUserCount: 100, config, out _));

        // Small fleet (10 users): MinDisableCount floor of 2 allows 2, trips at 3
        Assert.False(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.Disable, 1), Make(SyncActionKind.Disable, 2) }, linkedUserCount: 10, config, out _));
        Assert.True(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.Disable, 1), Make(SyncActionKind.Disable, 2), Make(SyncActionKind.Disable, 3) }, linkedUserCount: 10, config, out _));

        // Enable actions never trip the breaker
        var manyEnables = Enumerable.Range(0, 50).Select(i => Make(SyncActionKind.Enable, i)).ToList();
        Assert.False(InboundSyncPlanner.ShouldTrip(manyEnables, linkedUserCount: 50, config, out _));
    }

    [Fact]
    public void NotFoundSpacing_NeverDropsBelowFiveMinutes_WhateverIsConfigured()
    {
        var config = DefaultConfig();
        config.NotFoundConfirmationMinutes = 0;
        Assert.Equal(TimeSpan.FromMinutes(5), InboundSyncPlanner.MinimumNotFoundSpacing);

        var first = BaseInput();
        first.LookupStatus = KeycloakLookupStatus.UserNotFound;
        first.KeycloakUser = null;
        var plan1 = InboundSyncPlanner.Plan(first, config, Now);

        var second = BaseInput();
        second.LookupStatus = KeycloakLookupStatus.UserNotFound;
        second.KeycloakUser = null;
        second.NotFound = plan1.NotFound;
        var plan2 = InboundSyncPlanner.Plan(second, config, Now.AddMinutes(2));
        Assert.False(plan2.DeletionConfirmed);
        Assert.Empty(plan2.Actions);

        var third = BaseInput();
        third.LookupStatus = KeycloakLookupStatus.UserNotFound;
        third.KeycloakUser = null;
        third.NotFound = plan2.NotFound;
        Assert.True(InboundSyncPlanner.Plan(third, config, Now.AddMinutes(5)).DeletionConfirmed);
    }

    [Fact]
    public void HardDelete_IsOffByDefault()
    {
        Assert.False(new PluginConfiguration().EnableInboundHardDelete);
        Assert.False(new PluginConfiguration().AllowUnresolvedAliasLogin);
    }

    [Fact]
    public void CircuitBreaker_CountsTheRollingWindow_AndSeerrDeletions()
    {
        var config = DefaultConfig();
        config.CircuitBreakerWindowMinutes = 60;
        static PlannedAction Make(SyncActionKind kind, int i) => new() { Kind = kind, JellyfinUserId = Guid.NewGuid(), KeycloakSub = $"sub-{i}", JellyfinUsername = $"u{i}" };

        // One delete in this cycle is fine on its own...
        var oneDelete = new[] { Make(SyncActionKind.Delete, 1) };
        Assert.False(InboundSyncPlanner.ShouldTrip(oneDelete, 50, config, Array.Empty<BreakerWindowEntry>(), Now, out _));

        // ...but not when another was applied 30 minutes ago by a targeted cycle.
        var recent = new[] { new BreakerWindowEntry { AtUtc = Now.AddMinutes(-30), Kind = SyncActionKind.Delete, KeycloakSub = "sub-0" } };
        Assert.True(InboundSyncPlanner.ShouldTrip(oneDelete, 50, config, recent, Now, out var reason));
        Assert.Contains("last 60 min", reason!, StringComparison.Ordinal);

        // Entries older than the window no longer count.
        var old = new[] { new BreakerWindowEntry { AtUtc = Now.AddMinutes(-61), Kind = SyncActionKind.Delete, KeycloakSub = "sub-0" } };
        Assert.False(InboundSyncPlanner.ShouldTrip(oneDelete, 50, config, old, Now, out _));

        // Seerr deletions are deletions.
        Assert.True(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.SeerrDelete, 1), Make(SyncActionKind.SeerrDelete, 2) }, 50, config, Array.Empty<BreakerWindowEntry>(), Now, out _));

        // Disables accumulate across the window too (floor 2 for a small fleet).
        var twoRecentDisables = Enumerable.Range(0, 2).Select(i => new BreakerWindowEntry { AtUtc = Now.AddMinutes(-5), Kind = SyncActionKind.Disable, KeycloakSub = "d" + i }).ToArray();
        Assert.True(InboundSyncPlanner.ShouldTrip(new[] { Make(SyncActionKind.Disable, 9) }, 10, config, twoRecentDisables, Now, out _));
    }

    [Fact]
    public void PlanHash_IsOrderIndependent_AndBindsKindUserSubAndRevision()
    {
        var id = Guid.NewGuid();
        PlannedAction A(SyncActionKind kind, long rev, string sub = "sub-1") => new() { Kind = kind, JellyfinUserId = id, KeycloakSub = sub, LinkRevision = rev };

        var h1 = InboundSyncPlanner.ComputePlanHash(new[] { A(SyncActionKind.Disable, 1), A(SyncActionKind.SeerrRevoke, 1) });
        var h2 = InboundSyncPlanner.ComputePlanHash(new[] { A(SyncActionKind.SeerrRevoke, 1), A(SyncActionKind.Disable, 1) });
        Assert.Equal(h1, h2);
        Assert.Matches("^[0-9a-f]{64}$", h1);

        Assert.NotEqual(h1, InboundSyncPlanner.ComputePlanHash(new[] { A(SyncActionKind.Disable, 2), A(SyncActionKind.SeerrRevoke, 1) }));
        Assert.NotEqual(h1, InboundSyncPlanner.ComputePlanHash(new[] { A(SyncActionKind.Delete, 1), A(SyncActionKind.SeerrRevoke, 1) }));
        Assert.NotEqual(h1, InboundSyncPlanner.ComputePlanHash(new[] { A(SyncActionKind.Disable, 1, "sub-2"), A(SyncActionKind.SeerrRevoke, 1) }));
    }

    [Fact]
    public void PlannedActions_CaptureTheLinkRevision()
    {
        var input = BaseInput();
        input.Link.Revision = 42;
        input.HasJellyfinRole = false;
        var action = Assert.Single(InboundSyncPlanner.Plan(input, DefaultConfig(), Now).Actions);
        Assert.Equal(42, action.LinkRevision);
        Assert.Equal(input.Link.KeycloakSub, action.KeycloakSub);
        Assert.Equal(input.Link.JellyfinUserId, action.JellyfinUserId);
    }
}

[Collection("PluginConfig")]
public sealed class InboundSyncServiceTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _paths = new();
    private readonly FakeTimeProvider _time = new();
    private StubHttpMessageHandler? _handler;
    private OidcDiscoveryService? _discovery;
    private volatile bool _discoveryDown;
    private Action<string>? _onLookup;
    private Func<HttpResponseMessage>? _guardHealthResponse;

    public InboundSyncServiceTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
    }

    [Fact]
    public async Task ShadowMode_RecordsPendingActionsWithoutMutatingUsers_EnforceModeAppliesDisable()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);

        var (service, userManager, links, state, mutations) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" } },
            kcUsers: new Dictionary<string, (bool Enabled, string[] Roles)>
            {
                ["sub-alice"] = (true, Array.Empty<string>()) // lost jellyfin-user role
            });

        // 1. Shadow Mode ON (default): records pending action, ZERO Jellyfin mutations
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ShadowMode = true;
            c.EnableInboundSync = true;
        });

        var shadowResult = await service.ReconcileAllAsync("test-shadow", CancellationToken.None);
        Assert.True(shadowResult.Shadow);
        Assert.Empty(shadowResult.Applied);
        Assert.Equal(SyncActionKind.Disable, Assert.Single(shadowResult.Planned).Kind);
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);

        var snapshotAfterShadow = await state.GetSnapshotAsync(CancellationToken.None);
        Assert.Single(snapshotAfterShadow.PendingActions);

        // 2. Switch to Enforce Mode: disables user and sets DisabledByPlugin = true
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ShadowMode = false;
            c.EnableInboundSync = true;
        });

        var enforceResult = await service.ReconcileAllAsync("test-enforce", CancellationToken.None);
        Assert.False(enforceResult.Shadow);
        Assert.Single(enforceResult.Applied);
        Assert.True(alice.HasPermission(PermissionKind.IsDisabled));
        Assert.True(links.GetByJellyfinUserId(alice.Id)!.DisabledByPlugin);
        userManager.Verify(u => u.UpdateUserAsync(alice), Times.Once);

        // 3. Manual Jellyfin disable (DisabledByPlugin == false) is NEVER overridden by EnableAsync
        var bob = UserFactory.Create("bob", keycloakProvider: true, isDisabled: true);
        userManager.Setup(u => u.GetUserById(bob.Id)).Returns(bob);
        await links.AddAsync(new LinkRecord { JellyfinUserId = bob.Id, KeycloakSub = "sub-bob", KeycloakUsername = "bob", DisabledByPlugin = false }, CancellationToken.None);

        var enableRefused = await mutations.EnableAsync(bob.Id, "Keycloak access restored", CancellationToken.None);
        Assert.False(enableRefused.Success);
        Assert.True(bob.HasPermission(PermissionKind.IsDisabled));
    }

    [Fact]
    public async Task EnforceMode_CircuitBreakerHaltsEntireCycleWithoutMutatingAnyUser()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var u1 = UserFactory.Create("u1", keycloakProvider: true);
        var u2 = UserFactory.Create("u2", keycloakProvider: true);
        var u3 = UserFactory.Create("u3", keycloakProvider: true);

        var (service, userManager, _, state, _) = await BuildHarnessAsync(
            new[] { admin, u1, u2, u3 },
            new[]
            {
                new LinkRecord { JellyfinUserId = u1.Id, KeycloakSub = "sub-1", KeycloakUsername = "u1" },
                new LinkRecord { JellyfinUserId = u2.Id, KeycloakSub = "sub-2", KeycloakUsername = "u2" },
                new LinkRecord { JellyfinUserId = u3.Id, KeycloakSub = "sub-3", KeycloakUsername = "u3" }
            },
            kcUsers: new Dictionary<string, (bool Enabled, string[] Roles)>
            {
                ["sub-1"] = (false, Array.Empty<string>()),
                ["sub-2"] = (false, Array.Empty<string>()),
                ["sub-3"] = (false, Array.Empty<string>())
            });

        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.ShadowMode = false;
            c.EnableInboundSync = true;
            c.CircuitBreakerMaxDisablePercent = 10;
            c.CircuitBreakerMinDisableCount = 2;
        });

        var result = await service.ReconcileAllAsync("test-breaker", CancellationToken.None);

        Assert.True(result.BreakerTripped);
        Assert.Empty(result.Applied);
        Assert.Equal(3, result.Planned.Count);
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);

        var snap = await state.GetSnapshotAsync(CancellationToken.None);
        Assert.True(snap.CircuitBreaker.Tripped);
        Assert.Equal(3, snap.CircuitBreaker.HaltedActions.Count);
    }

    [Fact]
    public async Task CircuitBreaker_Latches_RequiresTheExactPlanHash_AndRevalidatesEachItem()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var u1 = UserFactory.Create("u1", keycloakProvider: true);
        var u2 = UserFactory.Create("u2", keycloakProvider: true);
        var u3 = UserFactory.Create("u3", keycloakProvider: true);
        var kcUsers = new Dictionary<string, (bool Enabled, string[] Roles)>
        {
            ["sub-1"] = (false, Array.Empty<string>()),
            ["sub-2"] = (false, Array.Empty<string>()),
            ["sub-3"] = (false, Array.Empty<string>())
        };

        var (service, userManager, links, state, _) = await BuildHarnessAsync(
            new[] { admin, u1, u2, u3 },
            new[]
            {
                new LinkRecord { JellyfinUserId = u1.Id, KeycloakSub = "sub-1", KeycloakUsername = "u1" },
                new LinkRecord { JellyfinUserId = u2.Id, KeycloakSub = "sub-2", KeycloakUsername = "u2" },
                new LinkRecord { JellyfinUserId = u3.Id, KeycloakSub = "sub-3", KeycloakUsername = "u3" }
            },
            kcUsers);
        ConfigureEnforce();

        var tripped = await service.ReconcileAllAsync("trip", CancellationToken.None);
        Assert.True(tripped.BreakerTripped);
        var hash = (await state.GetSnapshotAsync(CancellationToken.None)).CircuitBreaker.HaltedPlanHash;
        Assert.False(string.IsNullOrEmpty(hash));
        Assert.Equal(tripped.PlanHash, hash);

        // Latched: even a targeted cycle for one user does nothing.
        var latched = await service.SyncUsersAsync(new[] { "sub-1" }, "targeted", CancellationToken.None);
        Assert.True(latched.Skipped);
        Assert.True(latched.BreakerTripped);
        var latchedFull = await service.ReconcileAllAsync("again", CancellationToken.None);
        Assert.True(latchedFull.Skipped);
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);

        // A wrong or missing hash approves nothing.
        var wrong = await service.ApproveCircuitBreakerAsync("deadbeef", CancellationToken.None);
        Assert.True(wrong.Skipped);
        Assert.NotEmpty(wrong.Errors);
        Assert.True((await service.ApproveCircuitBreakerAsync(null, CancellationToken.None)).Skipped);
        Assert.True((await state.GetSnapshotAsync(CancellationToken.None)).CircuitBreaker.Tripped);

        // Between halt and approval: u2 is re-enabled in Keycloak, u3's link gets a new intent revision.
        kcUsers["sub-2"] = (true, new[] { "jellyfin-user" });
        Assert.True(await links.ReviseAsync(u3.Id, l => l.AllowKeycloakDelete = false, CancellationToken.None));

        var approved = await service.ApproveCircuitBreakerAsync(hash, CancellationToken.None);
        Assert.False(approved.Skipped);
        Assert.True(u1.HasPermission(PermissionKind.IsDisabled));   // still planned, same revision -> applied
        Assert.False(u2.HasPermission(PermissionKind.IsDisabled));  // no longer planned -> skipped
        Assert.False(u3.HasPermission(PermissionKind.IsDisabled));  // stale revision -> skipped
        Assert.Contains(approved.Notes, n => n.Contains("u2", StringComparison.Ordinal) && n.Contains("no longer planned", StringComparison.Ordinal));
        Assert.Contains(approved.Notes, n => n.Contains("u3", StringComparison.Ordinal) && n.Contains("no longer planned", StringComparison.Ordinal));
        userManager.Verify(u => u.UpdateUserAsync(u1), Times.Once);
        Assert.False((await state.GetSnapshotAsync(CancellationToken.None)).CircuitBreaker.Tripped);
    }

    [Fact]
    public async Task Approval_InShadowMode_AppliesNothing()
    {
        var u1 = UserFactory.Create("u1", keycloakProvider: true);
        var u2 = UserFactory.Create("u2", keycloakProvider: true);
        var u3 = UserFactory.Create("u3", keycloakProvider: true);
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var (service, userManager, _, state, _) = await BuildHarnessAsync(
            new[] { admin, u1, u2, u3 },
            new[]
            {
                new LinkRecord { JellyfinUserId = u1.Id, KeycloakSub = "sub-1", KeycloakUsername = "u1" },
                new LinkRecord { JellyfinUserId = u2.Id, KeycloakSub = "sub-2", KeycloakUsername = "u2" },
                new LinkRecord { JellyfinUserId = u3.Id, KeycloakSub = "sub-3", KeycloakUsername = "u3" }
            },
            new Dictionary<string, (bool Enabled, string[] Roles)>
            {
                ["sub-1"] = (false, Array.Empty<string>()),
                ["sub-2"] = (false, Array.Empty<string>()),
                ["sub-3"] = (false, Array.Empty<string>())
            });
        ConfigureEnforce();
        Assert.True((await service.ReconcileAllAsync("trip", CancellationToken.None)).BreakerTripped);
        var hash = (await state.GetSnapshotAsync(CancellationToken.None)).CircuitBreaker.HaltedPlanHash;

        ConfigureEnforce(shadow: true);
        var result = await service.ApproveCircuitBreakerAsync(hash, CancellationToken.None);
        Assert.True(result.Skipped);
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);
    }

    [Fact]
    public async Task IntentChange_BumpsTheRevision_BookkeepingDoesNot_AndTheNextCycleReplans()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (service, userManager, links, _, _) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" } },
            new Dictionary<string, (bool Enabled, string[] Roles)> { ["sub-alice"] = (false, Array.Empty<string>()) });

        // Plan in shadow mode, then change the link's intent: the recorded action carries the old revision.
        ConfigureEnforce(shadow: true);
        var shadow = await service.ReconcileAllAsync("shadow", CancellationToken.None);
        var planned = Assert.Single(shadow.Planned);
        Assert.Equal(links.GetByJellyfinUserId(alice.Id)!.Revision, planned.LinkRevision);

        Assert.True(await links.ReviseAsync(alice.Id, l => l.AllowPasswordSyncToKeycloak = false, CancellationToken.None));
        Assert.NotEqual(planned.LinkRevision, links.GetByJellyfinUserId(alice.Id)!.Revision);

        // Bookkeeping updates do not bump the revision.
        var revision = links.GetByJellyfinUserId(alice.Id)!.Revision;
        Assert.True(await links.UpdateAsync(alice.Id, l => l.DisabledReason = "x", CancellationToken.None));
        Assert.Equal(revision, links.GetByJellyfinUserId(alice.Id)!.Revision);

        // A fresh enforce cycle re-plans at the new revision and applies it.
        ConfigureEnforce();
        var enforce = await service.ReconcileAllAsync("enforce", CancellationToken.None);
        Assert.Equal(revision, Assert.Single(enforce.Planned).LinkRevision);
        Assert.True(alice.HasPermission(PermissionKind.IsDisabled), string.Join(" | ", enforce.Errors));
        userManager.Verify(u => u.UpdateUserAsync(alice), Times.Once);
    }

    [Fact]
    public async Task SuspendedLink_IsNeverEnforced()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (service, userManager, _, _, _) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice", InboundSuspended = true, InboundSuspendedReason = "revert-all" } },
            new Dictionary<string, (bool Enabled, string[] Roles)> { ["sub-alice"] = (false, Array.Empty<string>()) });
        ConfigureEnforce();

        await service.ReconcileAllAsync("enforce", CancellationToken.None);
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);
    }

    [Fact]
    public async Task PendingSeerrCleanup_InShadowMode_IsPreviewedAndPlanned_ButNeverExecuted()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var deletedId = Guid.NewGuid();
        var (service, _, _, state, _) = await BuildHarnessAsync(new[] { admin }, Array.Empty<LinkRecord>(), new Dictionary<string, (bool Enabled, string[] Roles)>(), withSeerr: true);
        await state.UpdateAsync(s => s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = deletedId, Username = "gone", QueuedUtc = DateTime.UtcNow }), CancellationToken.None);
        ConfigureEnforce(shadow: true, seerr: true);

        var result = await service.ReconcileAllAsync("shadow", CancellationToken.None);

        var planned = Assert.Single(result.Planned);
        Assert.True(planned.PendingCleanup);
        Assert.Equal(SyncActionKind.SeerrDelete, planned.Kind);
        Assert.Equal(0, SeerrRequests());
        var snap = await state.GetSnapshotAsync(CancellationToken.None);
        Assert.Single(snap.PendingSeerrCleanups);
        Assert.Contains(snap.PendingActions, a => a.PendingCleanup && a.JellyfinUserId == deletedId);
    }

    [Fact]
    public async Task PendingSeerrCleanup_WhileTheBreakerIsTripped_IsNeverExecuted()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var (service, _, _, state, _) = await BuildHarnessAsync(new[] { admin }, Array.Empty<LinkRecord>(), new Dictionary<string, (bool Enabled, string[] Roles)>(), withSeerr: true);
        await state.UpdateAsync(
            s =>
            {
                s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = Guid.NewGuid(), Username = "gone", QueuedUtc = DateTime.UtcNow });
                s.CircuitBreaker.Tripped = true;
                s.CircuitBreaker.Reason = "earlier";
            },
            CancellationToken.None);
        ConfigureEnforce(seerr: true);

        var result = await service.ReconcileAllAsync("enforce", CancellationToken.None);

        Assert.True(result.BreakerTripped);
        Assert.Equal(0, SeerrRequests());
        Assert.Single((await state.GetSnapshotAsync(CancellationToken.None)).PendingSeerrCleanups);
    }

    [Fact]
    public async Task PendingSeerrCleanups_CountTowardTheBreaker_AndTripItWithoutAnySeerrCall()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var (service, _, _, state, _) = await BuildHarnessAsync(new[] { admin }, Array.Empty<LinkRecord>(), new Dictionary<string, (bool Enabled, string[] Roles)>(), withSeerr: true);
        await state.UpdateAsync(
            s =>
            {
                s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = Guid.NewGuid(), Username = "gone-1", QueuedUtc = DateTime.UtcNow });
                s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = Guid.NewGuid(), Username = "gone-2", QueuedUtc = DateTime.UtcNow });
            },
            CancellationToken.None);
        ConfigureEnforce(seerr: true); // CircuitBreakerMaxDeletesPerCycle = 1

        var result = await service.ReconcileAllAsync("enforce", CancellationToken.None);

        Assert.True(result.BreakerTripped);
        Assert.Equal(0, SeerrRequests());
        var snap = await state.GetSnapshotAsync(CancellationToken.None);
        Assert.Equal(2, snap.CircuitBreaker.HaltedActions.Count(a => a.PendingCleanup));
        Assert.Equal(2, snap.PendingSeerrCleanups.Count);
    }

    [Fact]
    public async Task PendingSeerrCleanup_InEnforceModeWithTheBreakerClear_IsRetried_AndKeptWhenSeerrFails()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var (service, _, _, state, _) = await BuildHarnessAsync(new[] { admin }, Array.Empty<LinkRecord>(), new Dictionary<string, (bool Enabled, string[] Roles)>(), withSeerr: true);
        await state.UpdateAsync(s => s.PendingSeerrCleanups.Add(new PendingSeerrCleanup { JellyfinUserId = Guid.NewGuid(), Username = "gone", QueuedUtc = DateTime.UtcNow }), CancellationToken.None);
        ConfigureEnforce(seerr: true);

        var result = await service.ReconcileAllAsync("enforce", CancellationToken.None);

        Assert.False(result.BreakerTripped);
        Assert.True(SeerrRequests() > 0);
        var pending = Assert.Single((await state.GetSnapshotAsync(CancellationToken.None)).PendingSeerrCleanups);
        Assert.Equal(1, pending.Attempts);
    }

    [Fact]
    public async Task IndeterminateLookup_IsRecordedAsACycleError_SoTheAdminEventsCursorDoesNotAdvance()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);

        // A 404 that is NOT "User not found" (here "Realm not found") is indeterminate.
        var (service, userManager, _, _, _) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-weird", KeycloakUsername = "alice" } },
            new Dictionary<string, (bool Enabled, string[] Roles)>());
        ConfigureEnforce();

        var result = await service.SyncUsersAsync(new[] { "sub-weird" }, "admin-events", CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Contains("alice", StringComparison.Ordinal) && e.Contains("OtherNotFound", StringComparison.Ordinal));
        Assert.Empty(result.Planned);
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);
    }

    [Fact]
    public async Task Apply_IsRefused_WhenDiscoveryCannotBeReVerified_AfterPlanning()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (service, userManager, _, _, _) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" } },
            new Dictionary<string, (bool Enabled, string[] Roles)> { ["sub-alice"] = (false, Array.Empty<string>()) });
        ConfigureEnforce();

        // Mid-cycle (after the snapshot, before the apply) the cached discovery is dropped and Keycloak's
        // discovery document becomes unreachable: an unverified discovery must never be accepted.
        _onLookup = sub =>
        {
            if (sub == "sub-alice")
            {
                _discovery!.Invalidate();
                _discoveryDown = true;
            }
        };

        var result = await service.ReconcileAllAsync("enforce", CancellationToken.None);

        Assert.Single(result.Planned);
        Assert.Empty(result.Applied);
        Assert.Contains(result.Errors, e => e.Contains("re-verified", StringComparison.Ordinal));
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));
        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);
    }

    [Fact]
    public async Task PreApply_ForcesFreshDiscoveryAndRealmIdProbe_AndFailsClosedWhenPinnedRealmIdCannotBeConfirmed()
    {
        var admin = UserFactory.Create("admin", keycloakProvider: false, isAdmin: true);
        var alice = UserFactory.Create("alice", keycloakProvider: true);
        var (service, userManager, _, state, _) = await BuildHarnessAsync(
            new[] { admin, alice },
            new[] { new LinkRecord { JellyfinUserId = alice.Id, KeycloakSub = "sub-alice", KeycloakUsername = "alice" } },
            new Dictionary<string, (bool Enabled, string[] Roles)> { ["sub-alice"] = (false, Array.Empty<string>()) });
        ConfigureEnforce(webhooks: true);

        int DiscoveryCount() => _handler!.Requests.Count(r => r.Uri.AbsolutePath.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal));
        int HealthCount() => _handler!.Requests.Count(r => r.Uri.AbsolutePath.EndsWith("/realms/media/media-bridge/health", StringComparison.Ordinal));

        // (a) Mid-cycle discovery failure WITHOUT invalidating the cache: pre-apply must call discovery
        // with forceRefresh: true rather than reusing the 10-minute cache from CaptureConnectionAsync.
        _guardHealthResponse = () => GuardHealthJson("realm-uuid-1");
        _onLookup = sub =>
        {
            if (sub == "sub-alice")
            {
                // Deliberately keep the cache warm (no _discovery.Invalidate() and no clock advance).
                _discoveryDown = true;
            }
        };

        var discoveryBefore = DiscoveryCount();
        var discoveryFailed = await service.ReconcileAllAsync("enforce-discovery-down", CancellationToken.None);
        Assert.Equal(discoveryBefore + 2, DiscoveryCount());
        Assert.Single(discoveryFailed.Planned);
        Assert.Empty(discoveryFailed.Applied);
        Assert.Contains(discoveryFailed.Errors, e => e.Contains("re-verified", StringComparison.Ordinal));
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));
        Assert.Equal("realm-uuid-1", (await state.GetSnapshotAsync(CancellationToken.None)).PinnedRealmId);

        // (b) Mid-cycle Guard SPI probe returns 200 OK with NO realmId (probe cache NOT invalidated, clock NOT advanced):
        // pre-apply must force a fresh realm-ID probe and fail closed because PinnedRealmId is set.
        _discoveryDown = false;
        _guardHealthResponse = () => GuardHealthJson("realm-uuid-1");
        _onLookup = sub =>
        {
            if (sub == "sub-alice")
            {
                _guardHealthResponse = () => GuardHealthJson(null);
            }
        };

        var healthBeforeMissing = HealthCount();
        var missingRealmId = await service.ReconcileAllAsync("enforce-missing-realm-id", CancellationToken.None);
        Assert.Equal(healthBeforeMissing + 2, HealthCount());
        Assert.Single(missingRealmId.Planned);
        Assert.Empty(missingRealmId.Applied);
        Assert.Contains(missingRealmId.Errors, e => e.Contains("re-verified", StringComparison.Ordinal));
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));

        // (c) Mid-cycle Guard SPI probe FAILS (HTTP 503) while PinnedRealmId is set:
        // pre-apply must force a fresh realm-ID probe and fail closed.
        _guardHealthResponse = () => GuardHealthJson("realm-uuid-1");
        _onLookup = sub =>
        {
            if (sub == "sub-alice")
            {
                _guardHealthResponse = () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
        };

        var healthBeforeError = HealthCount();
        var probeFailed = await service.ReconcileAllAsync("enforce-probe-error", CancellationToken.None);
        Assert.Equal(healthBeforeError + 2, HealthCount());
        Assert.Single(probeFailed.Planned);
        Assert.Empty(probeFailed.Applied);
        Assert.Contains(probeFailed.Errors, e => e.Contains("re-verified", StringComparison.Ordinal));
        Assert.False(alice.HasPermission(PermissionKind.IsDisabled));

        // (d) At cycle start with PinnedRealmId already set, a fresh probe returning no realmId or failing
        // also halts the cycle (fail closed) even when webhooks are turned off.
        ConfigureEnforce(webhooks: false);
        _onLookup = null;
        _guardHealthResponse = () => GuardHealthJson(null);
        var healthBeforeStartMissing = HealthCount();
        var startMissing = await service.ReconcileAllAsync("start-missing-realm-id", CancellationToken.None);
        Assert.Equal(healthBeforeStartMissing + 1, HealthCount());
        Assert.True(startMissing.Skipped);
        Assert.Empty(startMissing.Applied);
        Assert.Contains(startMissing.Errors, e => e.Contains("fail closed", StringComparison.OrdinalIgnoreCase));

        _guardHealthResponse = () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        var healthBeforeStartError = HealthCount();
        var startError = await service.ReconcileAllAsync("start-probe-error", CancellationToken.None);
        Assert.Equal(healthBeforeStartError + 1, HealthCount());
        Assert.True(startError.Skipped);
        Assert.Empty(startError.Applied);
        Assert.Contains(startError.Errors, e => e.Contains("fail closed", StringComparison.OrdinalIgnoreCase));

        userManager.Verify(u => u.UpdateUserAsync(It.IsAny<User>()), Times.Never);

        // (e) Once fresh discovery and a fresh Guard SPI probe confirm the pinned realmId, the plan applies.
        _guardHealthResponse = () => GuardHealthJson("realm-uuid-1");
        var ok = await service.ReconcileAllAsync("enforce-ok", CancellationToken.None);
        Assert.Single(ok.Applied);
        Assert.True(alice.HasPermission(PermissionKind.IsDisabled));
        userManager.Verify(u => u.UpdateUserAsync(alice), Times.Once);
    }

    private static HttpResponseMessage GuardHealthJson(string? realmId) => StubHttpMessageHandler.Json(new
    {
        status = "ok",
        version = "1.0.0",
        realm = "media",
        realmId,
        clientId = "jellyfin-bridge",
        managedGroup = "jellyfin-managed",
        managedGroupExists = true,
        allowedRoles = new[] { "jellyfin-user", "seerr-user" },
        allowedGroups = new[] { "/jellyfin-managed" },
        webhookConfigured = true,
        listenerEnabled = true,
        adminEventsEnabled = true
    });

    private int SeerrRequests() => _handler!.Requests.Count(r => string.Equals(r.Uri.Host, "seerr", StringComparison.Ordinal));

    private void ConfigureEnforce(bool shadow = false, bool seerr = false, bool webhooks = false) => _pluginFixture.Configure(c =>
    {
        c.KeycloakPublicUrl = "https://auth.example.com";
        c.Realm = "media";
        c.ShadowMode = shadow;
        c.EnableInboundSync = true;
        c.EnableWebhooks = webhooks;
        c.CircuitBreakerMaxDisablePercent = 10;
        c.CircuitBreakerMinDisableCount = 2;
        if (seerr)
        {
            c.EnableSeerrSync = true;
            c.SeerrUrl = "http://seerr:5055";
        }
    });

    private async Task<(InboundSyncService Service, Mock<IUserManager> Users, LinkStore Links, SyncStateStore State, UserMutationService Mutations)> BuildHarnessAsync(
        User[] jfUsers,
        LinkRecord[] initialLinks,
        Dictionary<string, (bool Enabled, string[] Roles)> kcUsers,
        bool withSeerr = false)
    {
        var seerrEnabled = withSeerr;
        var bridgeJwt = JwtTestHelper.BuildUnsignedToken("RS256", new JsonObject
        {
            ["resource_access"] = new JsonObject
            {
                ["realm-management"] = new JsonObject
                {
                    ["roles"] = new JsonArray("view-users", "query-users", "query-groups", "query-clients")
                }
            }
        }, "sig");

        var handler = new StubHttpMessageHandler(req =>
        {
            var path = req.Uri.AbsolutePath;
            if (string.Equals(req.Uri.Host, "seerr", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            if (path.EndsWith("/realms/media/media-bridge/health", StringComparison.Ordinal))
            {
                return _guardHealthResponse?.Invoke() ?? new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            if (path.EndsWith("/admin/realms/media/users/sub-weird", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(new { error = "Realm not found." }, HttpStatusCode.NotFound);
            }

            if (path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                if (_discoveryDown)
                {
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                }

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
                return StubHttpMessageHandler.Json(new { access_token = bridgeJwt, expires_in = 300 });
            }

            if (path.EndsWith("/admin/realms/media/clients", StringComparison.Ordinal))
            {
                return StubHttpMessageHandler.Json(Array.Empty<KeycloakClient>());
            }

            if (path.Contains("/admin/realms/media/users/", StringComparison.Ordinal) && !path.Contains("/role-mappings", StringComparison.Ordinal) && !path.EndsWith("/groups", StringComparison.Ordinal))
            {
                _onLookup?.Invoke(path[(path.LastIndexOf('/') + 1)..]);
            }

            if (path.Contains("/admin/realms/media/roles/", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.Forbidden);
            }

            foreach (var (sub, info) in kcUsers)
            {
                if (path.EndsWith($"/admin/realms/media/users/{sub}", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new KeycloakUser { Id = sub, Username = sub, Enabled = info.Enabled });
                }

                if (path.EndsWith($"/admin/realms/media/users/{sub}/groups", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(new[] { new KeycloakGroup { Id = "g1", Name = "jellyfin-managed", Path = "/jellyfin-managed" } });
                }

                if (path.EndsWith($"/admin/realms/media/users/{sub}/role-mappings/realm/composite", StringComparison.Ordinal))
                {
                    return StubHttpMessageHandler.Json(info.Roles.Select(r => new KeycloakRole { Id = r, Name = r }).ToArray());
                }
            }

            return StubHttpMessageHandler.Json(new { error = "User not found" }, HttpStatusCode.NotFound);
        });

        _handler = handler;
        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths.Paths, NullLogger<SecretStore>.Instance, name => name switch
        {
            "JELLYFIN_KEYCLOAK_BRIDGE_SECRET" => "bridge-sec",
            "JELLYFIN_KEYCLOAK_SEERR_API_KEY" when seerrEnabled => "seerr-key",
            _ => null
        });
        var links = new LinkStore(_paths.Paths, NullLogger<LinkStore>.Instance);
        foreach (var l in initialLinks)
        {
            await links.AddAsync(l, CancellationToken.None);
        }

        var state = new SyncStateStore(_paths.Paths, NullLogger<SyncStateStore>.Instance);
        var audit = new AuditLogStore(_paths.Paths, NullLogger<AuditLogStore>.Instance);
        var suppression = new SyncSuppressionRegistry(_time);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        _discovery = discovery;
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guardClient = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guardClient, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
        var seerr = new SeerrSyncClient(factory, secrets, NullLogger<SeerrSyncClient>.Instance);

        var userManager = new Mock<IUserManager>();
        var list = jfUsers.ToList();
        userManager.Setup(u => u.GetUsers()).Returns(() => list);
        foreach (var u in list)
        {
            userManager.Setup(m => m.GetUserById(u.Id)).Returns(u);
        }

        userManager.Setup(u => u.UpdateUserAsync(It.IsAny<User>())).Returns(Task.CompletedTask);

        var sessionManager = new Mock<ISessionManager>();
        sessionManager.SetupGet(s => s.Sessions).Returns(Array.Empty<SessionInfo>());

        var deviceManager = new Mock<IDeviceManager>();
        deviceManager.Setup(d => d.GetDevices(It.IsAny<DeviceQuery>())).Returns(new QueryResult<Device>(Array.Empty<Device>()));

        var mutations = new UserMutationService(
            userManager.Object,
            sessionManager.Object,
            deviceManager.Object,
            links,
            new PerUserLockRegistry(),
            suppression,
            audit,
            seerr,
            state,
            _paths.Paths,
            NullLogger<UserMutationService>.Instance);

        var service = new InboundSyncService(
            userManager.Object,
            router,
            evaluator,
            discovery,
            mutations,
            seerr,
            links,
            state,
            suppression,
            audit,
            _time,
            NullLogger<InboundSyncService>.Instance);

        return (service, userManager, links, state, mutations);
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _paths.Dispose();
    }
}
