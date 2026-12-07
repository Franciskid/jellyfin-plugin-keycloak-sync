using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Models;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>
/// Bounded rolling audit log (<c>audit.jsonl</c>, rotated at 5 MB, 3 generations kept).
/// <see cref="Write(Jellyfin.Plugin.KeycloakSync.Models.AuditEntry)"/> never blocks: it drops the entry onto a bounded channel drained by
/// <see cref="Lifecycle.BackgroundWorkHostedService"/>, so it is safe inside provider callbacks.
/// </summary>
public sealed class AuditLogStore
{
    /// <summary>Rotation threshold.</summary>
    public const long MaxFileBytes = 5L * 1024 * 1024;

    /// <summary>Rotated generations kept.</summary>
    public const int Generations = 3;

    /// <summary>Maximum throttled entries per event name per minute.</summary>
    public const int ThrottleBudgetPerMinute = 30;

    /// <summary>Minimum time between two throttled entries with the same key.</summary>
    public static readonly TimeSpan ThrottleInterval = TimeSpan.FromMinutes(1);

    private readonly object _throttleGate = new();
    private readonly Dictionary<string, DateTime> _throttleLast = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _throttleBudget = new(StringComparer.Ordinal);
    private DateTime _throttleWindowStart = DateTime.MinValue;
    private readonly string _path;
    private readonly ILogger<AuditLogStore> _logger;
    private bool _tightened;
    private readonly SemaphoreSlim _fileGate = new(1, 1);
    private readonly Channel<AuditEntry> _channel = Channel.CreateBounded<AuditEntry>(
        new BoundedChannelOptions(4096) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    /// <summary>Initializes a new instance of the <see cref="AuditLogStore"/> class.</summary>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    public AuditLogStore(KeycloakSyncPaths paths, ILogger<AuditLogStore> logger)
    {
        _path = paths.AuditFile;
        _logger = logger;
    }

    /// <summary>Queues an entry without blocking.</summary>
    /// <param name="entry">The entry.</param>
    public void Write(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.TimeUtc == default)
        {
            entry.TimeUtc = DateTime.UtcNow;
        }

        if (!_channel.Writer.TryWrite(entry))
        {
            _logger.LogWarning("KeycloakSync: audit queue full, dropped {Event}.", entry.Event);
        }
    }

    /// <summary>Queues an entry without blocking.</summary>
    /// <param name="eventName">Event name.</param>
    /// <param name="message">Message.</param>
    /// <param name="severity">Severity.</param>
    /// <param name="jellyfinUserId">Jellyfin user id.</param>
    /// <param name="username">Username.</param>
    /// <param name="sub">Keycloak id.</param>
    /// <param name="shadow">Whether this is a Shadow Mode entry.</param>
    public void Write(string eventName, string message, string severity = "info", Guid? jellyfinUserId = null, string? username = null, string? sub = null, bool shadow = false)
        => Write(new AuditEntry
        {
            Event = eventName,
            Message = message,
            Severity = severity,
            JellyfinUserId = jellyfinUserId,
            Username = username,
            KeycloakSub = sub,
            Shadow = shadow
        });

    /// <summary>
    /// Queues an entry for an event that unauthenticated callers can trigger at will (rejected
    /// webhooks, rate-limited sign-ins). At most one entry per <paramref name="throttleKey"/> per
    /// <see cref="ThrottleInterval"/>, and at most <see cref="ThrottleBudgetPerMinute"/> throttled
    /// entries per event per minute, so a flood can never rotate the real history out of the log.
    /// </summary>
    /// <param name="throttleKey">What repeats (e.g. the remote address).</param>
    /// <param name="eventName">Event name.</param>
    /// <param name="message">Message.</param>
    /// <param name="severity">Severity.</param>
    /// <param name="jellyfinUserId">Jellyfin user id.</param>
    /// <param name="username">Username.</param>
    /// <returns>Whether the entry was queued.</returns>
    public bool WriteThrottled(string throttleKey, string eventName, string message, string severity = "warning", Guid? jellyfinUserId = null, string? username = null)
    {
        var now = DateTime.UtcNow;
        lock (_throttleGate)
        {
            if (now - _throttleWindowStart >= TimeSpan.FromMinutes(1))
            {
                _throttleWindowStart = now;
                _throttleBudget.Clear();
                foreach (var stale in _throttleLast.Where(p => now - p.Value >= ThrottleInterval).Select(p => p.Key).ToList())
                {
                    _throttleLast.Remove(stale);
                }
            }

            var key = eventName + "|" + throttleKey;
            if (_throttleLast.TryGetValue(key, out var last) && now - last < ThrottleInterval)
            {
                return false;
            }

            _throttleBudget.TryGetValue(eventName, out var used);
            if (used >= ThrottleBudgetPerMinute)
            {
                return false;
            }

            _throttleBudget[eventName] = used + 1;
            if (_throttleLast.Count < 10_000)
            {
                _throttleLast[key] = now;
            }
        }

        Write(eventName, message, severity, jellyfinUserId, username);
        return true;
    }

    /// <summary>Drains queued entries to disk until cancelled.</summary>
    /// <param name="cancellationToken">Stops the loop.</param>
    /// <returns>A task.</returns>
    public async Task RunWriterAsync(CancellationToken cancellationToken)
    {
        var batch = new List<AuditEntry>();
        try
        {
            while (await _channel.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                batch.Clear();
                while (batch.Count < 256 && _channel.Reader.TryRead(out var entry))
                {
                    batch.Add(entry);
                }

                try
                {
                    await AppendAsync(batch, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "KeycloakSync: could not write {Count} audit entries.", batch.Count);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down: flush what is left synchronously-ish.
            batch.Clear();
            while (_channel.Reader.TryRead(out var entry))
            {
                batch.Add(entry);
            }

            if (batch.Count > 0)
            {
                try
                {
                    await AppendAsync(batch, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "KeycloakSync: could not flush the audit log on shutdown.");
                }
            }
        }
    }

    /// <summary>Appends entries immediately (used by tests and by synchronous admin operations).</summary>
    /// <param name="entries">The entries.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task AppendAsync(IReadOnlyCollection<AuditEntry> entries, CancellationToken cancellationToken)
    {
        if (entries.Count == 0)
        {
            return;
        }

        var builder = new StringBuilder();
        foreach (var entry in entries)
        {
            builder.Append(JsonSerializer.Serialize(entry, LineOptions)).Append('\n');
        }

        await _fileGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            AtomicJsonFile.EnsureDirectory(Path.GetDirectoryName(_path)!, ownerOnly: true);
            RotateIfNeeded();
            await File.AppendAllTextAsync(_path, builder.ToString(), new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
            if (!_tightened)
            {
                // The audit log names users and Keycloak ids: owner-only, like every plugin data file.
                AtomicJsonFile.TightenWithWarning(_path, _logger);
                _tightened = true;
            }
        }
        finally
        {
            _fileGate.Release();
        }
    }

    /// <summary>Reads the most recent entries, newest first, optionally filtered by a substring.</summary>
    /// <param name="limit">Maximum entries.</param>
    /// <param name="filter">Case-insensitive substring over event, username, sub and message.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The entries.</returns>
    public async Task<IReadOnlyList<AuditEntry>> ReadRecentAsync(int limit, string? filter, CancellationToken cancellationToken)
    {
        limit = Math.Clamp(limit, 1, 2000);
        var result = new List<AuditEntry>();
        await _fileGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var files = new List<string> { _path };
            for (var i = 1; i <= Generations; i++)
            {
                files.Add(_path + "." + i);
            }

            foreach (var file in files.Where(File.Exists))
            {
                var lines = await File.ReadAllLinesAsync(file, cancellationToken).ConfigureAwait(false);
                for (var i = lines.Length - 1; i >= 0 && result.Count < limit; i--)
                {
                    if (string.IsNullOrWhiteSpace(lines[i]))
                    {
                        continue;
                    }

                    AuditEntry? entry;
                    try
                    {
                        entry = JsonSerializer.Deserialize<AuditEntry>(lines[i], LineOptions);
                    }
                    catch (JsonException)
                    {
                        continue;
                    }

                    if (entry is not null && Matches(entry, filter))
                    {
                        result.Add(entry);
                    }
                }

                if (result.Count >= limit)
                {
                    break;
                }
            }
        }
        finally
        {
            _fileGate.Release();
        }

        return result;
    }

    private static readonly JsonSerializerOptions LineOptions = new(AtomicJsonFile.Options) { WriteIndented = false };

    private static bool Matches(AuditEntry entry, string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return true;
        }

        return Contains(entry.Event, filter) || Contains(entry.Username, filter) || Contains(entry.KeycloakSub, filter)
            || Contains(entry.Message, filter) || Contains(entry.Severity, filter);

        static bool Contains(string? haystack, string needle) => haystack is not null && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);
    }

    private void RotateIfNeeded()
    {
        var info = new FileInfo(_path);
        if (!info.Exists || info.Length < MaxFileBytes)
        {
            return;
        }

        var oldest = _path + "." + Generations;
        if (File.Exists(oldest))
        {
            File.Delete(oldest);
        }

        for (var i = Generations - 1; i >= 1; i--)
        {
            var from = _path + "." + i;
            if (File.Exists(from))
            {
                File.Move(from, _path + "." + (i + 1), overwrite: true);
            }
        }

        File.Move(_path, _path + ".1", overwrite: true);
        _tightened = false;
    }
}
