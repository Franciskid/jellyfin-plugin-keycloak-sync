using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Models;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>
/// Persistent inbound-sync state (<c>sync-state.json</c>): pinned realm issuer, Admin Events
/// high-water mark and seen event ids, 404 first-seen tracking, the Shadow Mode pending-actions
/// queue, the circuit breaker and dashboard alerts. Atomic temp-file replace behind a
/// <see cref="SemaphoreSlim"/>.
/// </summary>
public sealed class SyncStateStore
{
    /// <summary>How many processed event ids are remembered for dedupe.</summary>
    public const int MaxSeenEventIds = 5000;

    /// <summary>How many alerts are kept.</summary>
    public const int MaxAlerts = 50;

    private readonly string _path;
    private readonly ILogger<SyncStateStore> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private SyncState _state;
    private string? _loadError;

    /// <summary>Initializes a new instance of the <see cref="SyncStateStore"/> class.</summary>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    public SyncStateStore(KeycloakSyncPaths paths, ILogger<SyncStateStore> logger)
    {
        _path = paths.SyncStateFile;
        _logger = logger;
        AtomicJsonFile.TightenWithWarning(_path, logger);
        _state = Load();
    }

    /// <summary>
    /// Gets the error that made <c>sync-state.json</c> unreadable, or null. While set, every write is
    /// refused and inbound sync halts: the pinned issuer, 404 observations and breaker are never
    /// silently reset to an empty state.
    /// </summary>
    public string? LoadError => Volatile.Read(ref _loadError);

    /// <summary>
    /// Administrator recovery from a corrupt state file: moves it aside (<c>.corrupt-{ticks}</c>) and
    /// starts from an empty state (the issuer is re-pinned on the next cycle).
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The path of the backup, or null when there was nothing to move.</returns>
    public async Task<string?> ResetCorruptStateAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string? backup = null;
            if (System.IO.File.Exists(_path))
            {
                backup = _path + ".corrupt-" + DateTime.UtcNow.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);
                System.IO.File.Move(_path, backup);
            }

            var fresh = new SyncState();
            await AtomicJsonFile.WriteAsync(_path, fresh, ownerOnly: true, cancellationToken).ConfigureAwait(false);
            _state = fresh;
            Volatile.Write(ref _loadError, null);
            return backup;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Returns a deep copy of the current state.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The copy.</returns>
    public async Task<SyncState> GetSnapshotAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return Clone(_state);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Applies a change and persists it atomically.</summary>
    /// <typeparam name="T">The result type.</typeparam>
    /// <param name="mutate">The change.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The change's result.</returns>
    public async Task<T> UpdateAsync<T>(Func<SyncState, T> mutate, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mutate);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (LoadError is { } error)
            {
                throw new InvalidOperationException("sync-state.json is corrupt (" + error + "); inbound sync is halted until an administrator resets it.");
            }

            var working = Clone(_state);
            var result = mutate(working);
            Trim(working);
            await AtomicJsonFile.WriteAsync(_path, working, ownerOnly: true, cancellationToken).ConfigureAwait(false);
            _state = working;
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Applies a change and persists it atomically.</summary>
    /// <param name="mutate">The change.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public Task UpdateAsync(Action<SyncState> mutate, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mutate);
        return UpdateAsync(
            s =>
            {
                mutate(s);
                return true;
            },
            cancellationToken);
    }

    /// <summary>Pins the immutable realm id on first sight and returns the pinned value (which may differ).</summary>
    /// <param name="realmId">The realm id just observed.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The pinned realm id.</returns>
    public Task<string?> PinRealmIdAsync(string realmId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(realmId);
        return UpdateAsync<string?>(
            s =>
            {
                if (string.IsNullOrEmpty(s.PinnedRealmId))
                {
                    s.PinnedRealmId = realmId;
                }

                return s.PinnedRealmId;
            },
            cancellationToken);
    }

    /// <summary>Raises a persistent dashboard alert (deduplicated by message).</summary>
    /// <param name="severity">Severity.</param>
    /// <param name="message">Message.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public Task RaiseAlertAsync(string severity, string message, CancellationToken cancellationToken)
        => UpdateAsync(
            s =>
            {
                if (s.Alerts.Any(a => string.Equals(a.Message, message, StringComparison.Ordinal)))
                {
                    return;
                }

                s.Alerts.Add(new DashboardAlert { Severity = severity, Message = message, RaisedAtUtc = DateTime.UtcNow });
            },
            cancellationToken);

    private static SyncState Clone(SyncState state)
        => JsonSerializer.Deserialize<SyncState>(JsonSerializer.SerializeToUtf8Bytes(state, AtomicJsonFile.Options), AtomicJsonFile.Options) ?? new SyncState();

    private static void Trim(SyncState state)
    {
        if (state.SeenEventIds.Count > MaxSeenEventIds)
        {
            state.SeenEventIds.RemoveRange(0, state.SeenEventIds.Count - MaxSeenEventIds);
        }

        if (state.Alerts.Count > MaxAlerts)
        {
            state.Alerts.RemoveRange(0, state.Alerts.Count - MaxAlerts);
        }
    }

    private SyncState Load()
    {
        try
        {
            return AtomicJsonFile.Read<SyncState>(_path) ?? new SyncState();
        }
        catch (Exception ex)
        {
            // Never fall back to an empty state silently: that would reset the issuer pin and breaker.
            _logger.LogCritical(ex, "KeycloakSync: could not read {Path}; inbound sync is halted until an administrator resets the state.", _path);
            _loadError = ex.Message;
            return new SyncState();
        }
    }
}
