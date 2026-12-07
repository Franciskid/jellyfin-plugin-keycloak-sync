using Jellyfin.Plugin.KeycloakSync.Security;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class AuthRateLimiterTests
{
    [Fact]
    public void PerUsernameLimit_EnforcesBudget_NormalizesCase_AndRecoversAfterWindow()
    {
        var time = new FakeTimeProvider();
        var limiter = new AuthRateLimiter(time);
        var window = TimeSpan.FromMinutes(5);

        // 5 attempts across different casings/whitespace share one bucket
        Assert.True(limiter.TryAcquire("alice", "10.0.0.1", perUsername: 5, perIp: 20, window).Allowed);
        time.Advance(TimeSpan.FromSeconds(10));
        Assert.True(limiter.TryAcquire("ALICE", "10.0.0.2", perUsername: 5, perIp: 20, window).Allowed);
        Assert.True(limiter.TryAcquire(" Alice ", "10.0.0.3", perUsername: 5, perIp: 20, window).Allowed);
        Assert.True(limiter.TryAcquire("alice", "10.0.0.4", perUsername: 5, perIp: 20, window).Allowed);
        Assert.True(limiter.TryAcquire("alice", "10.0.0.5", perUsername: 5, perIp: 20, window).Allowed);

        // 6th attempt refused
        var denied = limiter.TryAcquire("alice", "10.0.0.6", perUsername: 5, perIp: 20, window);
        Assert.False(denied.Allowed);
        Assert.Contains("account", denied.Reason!, StringComparison.OrdinalIgnoreCase);
        Assert.True(denied.RetryAfter > TimeSpan.Zero);

        // Flooding while locked out must NOT extend the lockout window
        time.Advance(TimeSpan.FromSeconds(289));
        Assert.False(limiter.TryAcquire("alice", "10.0.0.6", perUsername: 5, perIp: 20, window).Allowed);

        // At T+300s, the first attempt (recorded at T+0) ages out and 1 slot opens
        time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(limiter.TryAcquire("alice", "10.0.0.6", perUsername: 5, perIp: 20, window).Allowed);

        // Next immediate attempt is refused again until the T+10s hits age out
        Assert.False(limiter.TryAcquire("alice", "10.0.0.6", perUsername: 5, perIp: 20, window).Allowed);
    }

    [Fact]
    public void PerIpLimit_EnforcesAcrossDistinctUsernames_WithoutConsumingUsernameBudgetOnRefusal()
    {
        var time = new FakeTimeProvider();
        var limiter = new AuthRateLimiter(time);
        var window = TimeSpan.FromMinutes(5);

        for (var i = 0; i < 3; i++)
        {
            Assert.True(limiter.TryAcquire($"user-{i}", "203.0.113.10", perUsername: 5, perIp: 3, window).Allowed);
        }

        // 4th attempt from same IP for a brand-new username is refused
        var ipDenied = limiter.TryAcquire("victim", "203.0.113.10", perUsername: 5, perIp: 3, window);
        Assert.False(ipDenied.Allowed);
        Assert.Contains("address", ipDenied.Reason!, StringComparison.OrdinalIgnoreCase);
        Assert.True(ipDenied.RetryAfter > TimeSpan.Zero);

        // Because the refused attempt was NOT recorded in victim's username bucket,
        // victim still has their full budget from another IP.
        for (var i = 0; i < 5; i++)
        {
            Assert.True(limiter.TryAcquire("victim", "198.51.100.2", perUsername: 5, perIp: 10, window).Allowed);
        }

        // IP recovers once the window elapses
        time.Advance(window);
        Assert.True(limiter.TryAcquire("fresh-user", "203.0.113.10", perUsername: 5, perIp: 3, window).Allowed);
    }

    [Fact]
    public void Reset_ClearsUsernameBudgetImmediately()
    {
        var time = new FakeTimeProvider();
        var limiter = new AuthRateLimiter(time);
        var window = TimeSpan.FromMinutes(5);

        Assert.True(limiter.TryAcquire("bob", "10.0.0.1", perUsername: 2, perIp: 20, window).Allowed);
        Assert.True(limiter.TryAcquire("bob", "10.0.0.1", perUsername: 2, perIp: 20, window).Allowed);
        Assert.False(limiter.TryAcquire("bob", "10.0.0.1", perUsername: 2, perIp: 20, window).Allowed);

        limiter.Reset(" BOB ");
        Assert.True(limiter.TryAcquire("bob", "10.0.0.1", perUsername: 2, perIp: 20, window).Allowed);
    }

    [Fact]
    public async Task ConcurrentAttempts_NeverExceedTheBudget()
    {
        var limiter = new AuthRateLimiter(new FakeTimeProvider());
        var window = TimeSpan.FromMinutes(5);
        const int Budget = 5;
        var allowed = 0;

        using var start = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 64).Select(i => Task.Run(() =>
        {
            start.Wait();
            if (limiter.TryAcquire(i % 2 == 0 ? "carol" : " CAROL ", "10.0.0." + (i % 250), Budget, 1000, window).Allowed)
            {
                Interlocked.Increment(ref allowed);
            }
        })).ToArray();

        start.Set();
        await Task.WhenAll(tasks);
        Assert.Equal(Budget, allowed);
    }

    [Fact]
    public async Task ConcurrentAttempts_FromOneIp_NeverExceedTheIpBudget()
    {
        var limiter = new AuthRateLimiter(new FakeTimeProvider());
        var allowed = 0;
        using var start = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 64).Select(i => Task.Run(() =>
        {
            start.Wait();
            if (limiter.TryAcquire("user-" + i, "203.0.113.7", 5, 3, TimeSpan.FromMinutes(5)).Allowed)
            {
                Interlocked.Increment(ref allowed);
            }
        })).ToArray();

        start.Set();
        await Task.WhenAll(tasks);
        Assert.Equal(3, allowed);
    }

    [Theory]
    [InlineData("alice", "ALICE")]
    [InlineData(" alice ", "ALICE")]
    [InlineData("\uFF41\uFF4C\uFF49\uFF43\uFF45", "ALICE")] // full-width letters fold to ASCII under NFKC
    [InlineData(null, "")]
    public void Canonicalize_FoldsCaseWhitespaceAndCompatibilityForms(string? input, string expected)
    {
        Assert.Equal(expected, AuthRateLimiter.Canonicalize(input));
    }

    [Fact]
    public void CompatibilityVariants_ShareOneBudget()
    {
        var limiter = new AuthRateLimiter(new FakeTimeProvider());
        var window = TimeSpan.FromMinutes(5);
        Assert.True(limiter.TryAcquire("alice", null, 2, 20, window).Allowed);
        Assert.True(limiter.TryAcquire("\uFF41\uFF4C\uFF49\uFF43\uFF45", null, 2, 20, window).Allowed);
        Assert.False(limiter.TryAcquire("ALICE", null, 2, 20, window).Allowed);
    }
}
