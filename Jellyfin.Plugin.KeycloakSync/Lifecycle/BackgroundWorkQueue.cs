using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>
/// Bounded queue of side effects (snapshot writes, Seerr sync, provisioning, audit) that must not
/// run inside Jellyfin's provider callbacks or event handlers. <see cref="TryEnqueue"/> never blocks.
/// </summary>
public sealed class BackgroundWorkQueue
{
    /// <summary>The default capacity.</summary>
    public const int DefaultCapacity = 1024;

    // FullMode.Wait: TryWrite returns false when the queue is full (DropWrite would return true and
    // silently discard the item, so the caller could never tell).
    private readonly Channel<WorkItem> _channel;

    private readonly ILogger<BackgroundWorkQueue> _logger;

    /// <summary>Initializes a new instance of the <see cref="BackgroundWorkQueue"/> class.</summary>
    /// <param name="logger">Logger.</param>
    public BackgroundWorkQueue(ILogger<BackgroundWorkQueue> logger)
        : this(logger, DefaultCapacity)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="BackgroundWorkQueue"/> class with a given capacity (tests).</summary>
    /// <param name="logger">Logger.</param>
    /// <param name="capacity">Capacity.</param>
    internal BackgroundWorkQueue(ILogger<BackgroundWorkQueue> logger, int capacity)
    {
        _logger = logger;
        _channel = Channel.CreateBounded<WorkItem>(new BoundedChannelOptions(capacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
    }

    /// <summary>Queues work without blocking. Returns false when the queue is full.</summary>
    /// <param name="name">A name for logs.</param>
    /// <param name="work">The work.</param>
    /// <returns>Whether it was queued.</returns>
    public bool TryEnqueue(string name, Func<CancellationToken, Task> work)
    {
        if (_channel.Writer.TryWrite(new WorkItem(name, work)))
        {
            return true;
        }

        _logger.LogWarning("KeycloakSync: background queue full; dropped {Work}.", name);
        return false;
    }

    /// <summary>Runs queued work until cancelled.</summary>
    /// <param name="cancellationToken">Stops the loop.</param>
    /// <returns>A task.</returns>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var item in _channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                try
                {
                    await item.Work(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "KeycloakSync: background work {Work} failed.", item.Name);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown.
        }
    }

    private sealed record WorkItem(string Name, Func<CancellationToken, Task> Work);
}

/// <summary>
/// Per-Jellyfin-user async locks. Lock order is always <c>PluginPerUserLock</c> then Jellyfin's
/// internal user lock (taken inside <c>IUserManager</c>). These locks are NEVER taken from inside
/// <c>IAuthenticationProvider.Authenticate</c> / <c>ChangePassword</c>, which already run under
/// Jellyfin's lock.
/// </summary>
public sealed class PerUserLockRegistry
{
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _locks = new();

    /// <summary>Acquires the lock of one user.</summary>
    /// <param name="jellyfinUserId">The user id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A handle that releases the lock when disposed.</returns>
    public async Task<IDisposable> AcquireAsync(Guid jellyfinUserId, CancellationToken cancellationToken)
    {
        var gate = _locks.GetOrAdd(jellyfinUserId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Releaser(gate);
    }

    private sealed class Releaser : IDisposable
    {
        private SemaphoreSlim? _gate;

        public Releaser(SemaphoreSlim gate)
        {
            _gate = gate;
        }

        public void Dispose() => Interlocked.Exchange(ref _gate, null)?.Release();
    }
}

/// <summary>Drains the <see cref="BackgroundWorkQueue"/> and the audit log channel.</summary>
public sealed class BackgroundWorkHostedService : BackgroundService
{
    private readonly BackgroundWorkQueue _queue;
    private readonly AuditLogStore _audit;

    /// <summary>Initializes a new instance of the <see cref="BackgroundWorkHostedService"/> class.</summary>
    /// <param name="queue">Work queue.</param>
    /// <param name="audit">Audit log.</param>
    public BackgroundWorkHostedService(BackgroundWorkQueue queue, AuditLogStore audit)
    {
        _queue = queue;
        _audit = audit;
    }

    /// <inheritdoc />
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
        => Task.WhenAll(_queue.RunAsync(stoppingToken), _audit.RunWriterAsync(stoppingToken));
}
