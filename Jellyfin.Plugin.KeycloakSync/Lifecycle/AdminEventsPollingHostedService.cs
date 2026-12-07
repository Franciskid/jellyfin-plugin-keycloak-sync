using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>How one Admin Event is handled.</summary>
public enum AdminEventScope
{
    /// <summary>Not relevant.</summary>
    Ignore,

    /// <summary>Concerns one user: targeted sync.</summary>
    User,

    /// <summary>Groups, roles, composites or realm settings changed: full reconcile.</summary>
    Structural
}

/// <summary>
/// Tier 1 inbound watcher. <see cref="StartAsync"/> makes ZERO network calls: it only starts a
/// background loop, which first runs a startup reconcile and then polls
/// <c>GET /admin/realms/{realm}/admin-events</c> every ~30 s with <c>dateFrom = highWater - 10 000 ms</c>,
/// <c>direction=asc</c>, <c>max=100</c> (paginated until drained) over <c>USER</c>,
/// <c>REALM_ROLE_MAPPING</c>, <c>CLIENT_ROLE_MAPPING</c>, <c>GROUP_MEMBERSHIP</c>, <c>GROUP</c>,
/// <c>REALM_ROLE</c>, <c>CLIENT_ROLE</c> and <c>REALM</c>. Events are deduplicated by id; the
/// high-water mark moves to the newest event <c>time</c> only after processing succeeded. User events
/// trigger a targeted sync, structural events one debounced full reconcile, and a gap longer than
/// the event retention forces a full reconcile.
/// </summary>
public sealed class AdminEventsPollingHostedService : IHostedService, IDisposable
{
    /// <summary>Overlap re-read on every poll.</summary>
    public const long OverlapMs = 10_000;

    /// <summary>Page size.</summary>
    public const int PageSize = 100;

    /// <summary>Message (and alert) raised when the realm does not store admin events.</summary>
    public const string AdminEventsDisabledMessage = "Realm admin events are not saved: Keycloak admin-console changes reach Jellyfin only through the 15-minute reconcile. Enable Realm Settings > Events > Admin events > Save events.";

    /// <summary>How often the realm's admin-event setting is re-checked.</summary>
    public static readonly TimeSpan RealmCheckInterval = TimeSpan.FromMinutes(10);

    /// <summary>Resource types polled.</summary>
    public static readonly IReadOnlyList<string> ResourceTypes = new[]
    {
        "USER", "REALM_ROLE_MAPPING", "CLIENT_ROLE_MAPPING", "GROUP_MEMBERSHIP", "GROUP", "REALM_ROLE", "CLIENT_ROLE", "REALM"
    };

    private static readonly Regex UserPath = new("^users/(?<sub>[^/]+)(/|$)", RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private readonly KeycloakClientRouter _router;
    private readonly InboundSyncService _sync;
    private readonly MutationGuardEvaluator _guard;
    private readonly SyncStateStore _state;
    private readonly SyncSuppressionRegistry _suppression;
    private readonly TimeProvider _time;
    private readonly ILogger<AdminEventsPollingHostedService> _logger;
    private CancellationTokenSource? _stopping;
    private Task? _loop;
    private DateTimeOffset _lastRealmCheck = DateTimeOffset.MinValue;
    private long? _realmAdminEventsExpirationSeconds;

    /// <summary>Initializes a new instance of the <see cref="AdminEventsPollingHostedService"/> class.</summary>
    /// <param name="router">Backend router.</param>
    /// <param name="sync">Inbound sync.</param>
    /// <param name="guard">Media-only evaluator (baseline cache).</param>
    /// <param name="state">Sync state.</param>
    /// <param name="suppression">Echo suppression.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public AdminEventsPollingHostedService(
        KeycloakClientRouter router,
        InboundSyncService sync,
        MutationGuardEvaluator guard,
        SyncStateStore state,
        SyncSuppressionRegistry suppression,
        TimeProvider time,
        ILogger<AdminEventsPollingHostedService> logger)
    {
        _router = router;
        _sync = sync;
        _guard = guard;
        _state = state;
        _suppression = suppression;
        _time = time;
        _logger = logger;
    }

    /// <summary>Classifies an Admin Event.</summary>
    /// <param name="adminEvent">The event.</param>
    /// <param name="sub">The user it concerns, for <see cref="AdminEventScope.User"/>.</param>
    /// <returns>The scope.</returns>
    public static AdminEventScope Classify(KeycloakAdminEvent adminEvent, out string? sub)
    {
        ArgumentNullException.ThrowIfNull(adminEvent);
        sub = null;
        var type = (adminEvent.ResourceType ?? string.Empty).ToUpperInvariant();
        var path = adminEvent.ResourcePath ?? string.Empty;
        var match = UserPath.Match(path);
        if (match.Success && type is "USER" or "REALM_ROLE_MAPPING" or "CLIENT_ROLE_MAPPING" or "GROUP_MEMBERSHIP")
        {
            sub = match.Groups["sub"].Value;
            return AdminEventScope.User;
        }

        return type switch
        {
            // Role mappings on groups, group edits/deletes, role and composite edits, realm settings:
            // any of them can change many users' effective access at once.
            "GROUP" or "GROUP_MEMBERSHIP" or "REALM_ROLE" or "CLIENT_ROLE" or "REALM" or "REALM_ROLE_MAPPING" or "CLIENT_ROLE_MAPPING" => AdminEventScope.Structural,
            _ => AdminEventScope.Ignore
        };
    }

    /// <summary>
    /// The longest gap the cursor may cover before a full reconcile is forced: the configured hours,
    /// shortened to the realm's own admin-event retention (<c>adminEventsExpiration</c>, minus a one-minute
    /// margin) when Keycloak reports one — events older than that are already gone.
    /// </summary>
    /// <param name="configuredHours">The configured <c>AdminEventsMaxGapHours</c>.</param>
    /// <param name="realmExpirationSeconds">The realm's retention in seconds, when known.</param>
    /// <returns>The maximum gap in milliseconds.</returns>
    public static long EffectiveMaxGapMs(int configuredHours, long? realmExpirationSeconds)
    {
        var configured = (long)TimeSpan.FromHours(Math.Clamp(configuredHours, 1, 24 * 30)).TotalMilliseconds;
        if (realmExpirationSeconds is not > 0)
        {
            return configured;
        }

        var realm = Math.Max(60_000L, (realmExpirationSeconds.Value * 1000L) - 60_000L);
        return Math.Min(configured, realm);
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        // No network here: Jellyfin awaits every hosted service's StartAsync during startup.
        _stopping = new CancellationTokenSource();
        _loop = Task.Run(() => RunAsync(_stopping.Token), CancellationToken.None);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_stopping is null || _loop is null)
        {
            return;
        }

        await _stopping.CancelAsync().ConfigureAwait(false);
        try
        {
            await _loop.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected.
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stopping?.Dispose();
    }

    /// <summary>Runs one poll (exposed for "Poll now" and tests).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Number of events processed.</returns>
    public async Task<int> PollOnceAsync(CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var reader = await _router.GetReaderAsync(cancellationToken).ConfigureAwait(false);
        if (reader is GuardSpiKeycloakAdminClient)
        {
            // Tier 2 without read roles: webhooks + the 15-minute reconcile cover inbound sync. The SPI's
            // health still says whether the realm stores admin events.
            var probe = await _router.DetectGuardSpiAsync(false, cancellationToken).ConfigureAwait(false);
            if (probe.Health is { } health)
            {
                await ReportAdminEventsSettingAsync(health.AdminEventsEnabled, cancellationToken).ConfigureAwait(false);
            }

            return 0;
        }

        await CheckRealmAdminEventsAsync(reader, cancellationToken).ConfigureAwait(false);

        var state = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
        var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
        var maxGapMs = EffectiveMaxGapMs(config.AdminEventsMaxGapHours, _realmAdminEventsExpirationSeconds);
        var forceFull = false;
        var highWater = state.AdminEventsHighWaterMs;
        if (highWater <= 0 || nowMs - highWater > maxGapMs)
        {
            // First run, or events may have expired while we were away.
            forceFull = true;
            highWater = nowMs - OverlapMs;
        }

        var seen = new HashSet<string>(state.SeenEventIds, StringComparer.Ordinal);
        var fresh = new List<KeycloakAdminEvent>();
        var from = Math.Max(0, highWater - OverlapMs);
        for (var first = 0; first < 10_000; first += PageSize)
        {
            var page = await reader.GetAdminEventsAsync(from, first, PageSize, ResourceTypes, cancellationToken).ConfigureAwait(false);
            fresh.AddRange(page.Where(e => !seen.Contains(e.DedupeKey)));
            if (page.Count < PageSize)
            {
                break;
            }
        }

        var subs = new HashSet<string>(StringComparer.Ordinal);
        var structural = forceFull;
        foreach (var adminEvent in fresh)
        {
            switch (Classify(adminEvent, out var sub))
            {
                case AdminEventScope.User when sub is not null:
                    if (!_suppression.IsKeycloakUserSuppressed(sub))
                    {
                        subs.Add(sub);
                    }

                    break;
                case AdminEventScope.Structural:
                    structural = true;
                    break;
            }
        }

        // Any failure (a skipped cycle OR a per-user error) leaves the cursor and the seen set untouched,
        // so the same events are re-read and re-processed on the next poll. If the failure persists past
        // the retention gap, the gap rule forces a full reconcile instead.
        if (structural)
        {
            _guard.InvalidateBaseline();
            _router.Standard.InvalidateClientCache();
            var full = await _sync.ReconcileAllAsync(forceFull ? "admin-events:gap" : "admin-events:structural", cancellationToken).ConfigureAwait(false);
            ThrowIfFailed(full);
        }
        else if (subs.Count > 0)
        {
            var targeted = await _sync.SyncUsersAsync(subs, "admin-events", cancellationToken).ConfigureAwait(false);
            ThrowIfFailed(targeted);
        }

        // Only now that processing succeeded does the high-water mark move.
        var newest = fresh.Count > 0 ? Math.Max(highWater, fresh.Max(e => e.Time)) : Math.Max(highWater, state.AdminEventsHighWaterMs);
        await _state.UpdateAsync(
            s =>
            {
                s.AdminEventsHighWaterMs = Math.Max(s.AdminEventsHighWaterMs, newest);
                s.SeenEventIds.AddRange(fresh.Select(e => e.DedupeKey));
                s.LastAdminEventsPollUtc = _time.GetUtcNow().UtcDateTime;
                s.LastAdminEventsError = s.Alerts.Any(a => string.Equals(a.Message, AdminEventsDisabledMessage, StringComparison.Ordinal)) ? AdminEventsDisabledMessage : null;
            },
            cancellationToken).ConfigureAwait(false);
        return fresh.Count;
    }

    private async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Let Jellyfin finish starting before touching the network.
            await Task.Delay(TimeSpan.FromSeconds(15), _time, stoppingToken).ConfigureAwait(false);
            if (IsConfigured())
            {
                var startup = await _sync.ReconcileAllAsync("startup", stoppingToken).ConfigureAwait(false);
                _logger.LogInformation(
                    "KeycloakSync: startup reconcile examined {Count} users, planned {Planned} actions (shadow: {Shadow}).",
                    startup.UsersExamined,
                    startup.Planned.Count,
                    startup.Shadow);
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "KeycloakSync: startup reconcile failed.");
        }

        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            var interval = TimeSpan.FromSeconds(Math.Clamp(Plugin.Config.AdminEventsPollIntervalSeconds, 10, 3600));
            try
            {
                if (IsConfigured())
                {
                    await PollOnceAsync(stoppingToken).ConfigureAwait(false);
                    failures = 0;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                failures++;
                _logger.LogWarning(ex, "KeycloakSync: Admin Events poll failed ({Failures} in a row).", failures);
                try
                {
                    await _state.UpdateAsync(s => s.LastAdminEventsError = ex.Message, stoppingToken).ConfigureAwait(false);
                }
                catch (Exception stateEx) when (stateEx is not OperationCanceledException)
                {
                    _logger.LogDebug(stateEx, "KeycloakSync: could not record the poll error.");
                }
            }

            // Back off up to 10 minutes while Keycloak is down.
            var delay = failures == 0 ? interval : TimeSpan.FromSeconds(Math.Min(600, interval.TotalSeconds * Math.Pow(2, Math.Min(failures, 5))));
            try
            {
                await Task.Delay(delay, _time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private static void ThrowIfFailed(SyncCycleResult result)
    {
        if (result.Skipped || result.Errors.Count > 0)
        {
            throw new InvalidOperationException(
                "Admin events not consumed (will be retried): "
                + (result.Errors.Count > 0 ? string.Join("; ", result.Errors.Take(3)) : "the sync cycle was skipped"));
        }
    }

    private async Task CheckRealmAdminEventsAsync(IKeycloakAdminClient reader, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        if (now - _lastRealmCheck < RealmCheckInterval)
        {
            return;
        }

        _lastRealmCheck = now;
        try
        {
            var realm = await reader.GetRealmAsync(cancellationToken).ConfigureAwait(false);
            if (realm.AdminEventsEnabled is { } enabled)
            {
                await ReportAdminEventsSettingAsync(enabled, cancellationToken).ConfigureAwait(false);
            }

            _realmAdminEventsExpirationSeconds = realm.AdminEventsExpirationSeconds;
            if (!string.IsNullOrEmpty(realm.Id))
            {
                // Learn the immutable realm id (webhooks are then also checked against it).
                var pinned = await _state.PinRealmIdAsync(realm.Id, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(pinned, realm.Id, StringComparison.Ordinal))
                {
                    await _state.RaiseAlertAsync("critical", $"Realm identity changed: pinned realm id {pinned}, Keycloak now reports {realm.Id}. Re-pin from the dashboard if intended.", cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Without view-realm the setting cannot be read; an empty event stream is then ambiguous.
            _logger.LogDebug(ex, "KeycloakSync: could not read the realm's admin-event setting (view-realm not granted?).");
        }
    }

    private async Task ReportAdminEventsSettingAsync(bool enabled, CancellationToken cancellationToken)
    {
        if (!enabled)
        {
            _logger.LogWarning("KeycloakSync: {Message}", AdminEventsDisabledMessage);
            await _state.RaiseAlertAsync("warning", AdminEventsDisabledMessage, cancellationToken).ConfigureAwait(false);
            return;
        }

        var snapshot = await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false);
        if (snapshot.Alerts.Any(a => string.Equals(a.Message, AdminEventsDisabledMessage, StringComparison.Ordinal)))
        {
            await _state.UpdateAsync(s => s.Alerts.RemoveAll(a => string.Equals(a.Message, AdminEventsDisabledMessage, StringComparison.Ordinal)), cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool IsConfigured()
    {
        var config = Plugin.Config;
        return config.EnableInboundSync && !string.IsNullOrWhiteSpace(config.KeycloakPublicUrl) && !string.IsNullOrWhiteSpace(config.Realm);
    }
}
