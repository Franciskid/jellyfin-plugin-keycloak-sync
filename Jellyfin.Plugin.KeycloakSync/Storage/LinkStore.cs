using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Models;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>
/// Persistent Jellyfin-user to Keycloak-user links (<c>links.json</c>, schema-versioned, atomic
/// temp-file replace). Readers get a lock-free immutable snapshot, which is what the
/// authentication provider uses: it must never wait on a plugin lock while Jellyfin holds its own.
/// Writers serialize on a <see cref="SemaphoreSlim"/> and swap in a new snapshot.
/// </summary>
public sealed class LinkStore
{
    private readonly string _path;
    private readonly ILogger<LinkStore> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    // Single-use initial-password windows consumed in memory (lock-free) by the provider; the
    // persisted deadline is cleared afterwards on the background queue.
    private readonly ConcurrentDictionary<Guid, byte> _consumedInitialWindows = new();

    private volatile Snapshot _snapshot;
    private long _lastRevision;

    /// <summary>Initializes a new instance of the <see cref="LinkStore"/> class.</summary>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    public LinkStore(KeycloakSyncPaths paths, ILogger<LinkStore> logger)
    {
        _path = paths.LinksFile;
        _logger = logger;
        AtomicJsonFile.TightenWithWarning(_path, logger);
        _snapshot = new Snapshot(LoadFromDisk());
        _lastRevision = _snapshot.Links.Select(l => l.Revision).DefaultIfEmpty(0).Max();
    }

    /// <summary>Gets every link (read-only snapshot).</summary>
    public IReadOnlyList<LinkRecord> All => _snapshot.Links;

    /// <summary>Gets a link by Jellyfin user id, lock-free.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <returns>The link or null.</returns>
    public LinkRecord? GetByJellyfinUserId(Guid jellyfinUserId)
        => _snapshot.ByUser.TryGetValue(jellyfinUserId, out var link) ? link : null;

    /// <summary>Gets a link by Keycloak id, lock-free.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <returns>The link or null.</returns>
    public LinkRecord? GetBySub(string? sub)
        => !string.IsNullOrEmpty(sub) && _snapshot.BySub.TryGetValue(sub, out var link) ? link : null;

    /// <summary>
    /// Finds a link by cached Keycloak username or email (case-insensitive), lock-free. Returns null
    /// when the identifier is ambiguous.
    /// </summary>
    /// <param name="identifier">What the user typed.</param>
    /// <returns>The link or null.</returns>
    public LinkRecord? FindByKeycloakIdentifier(string? identifier)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            return null;
        }

        var trimmed = identifier.Trim();
        var matches = _snapshot.Links
            .Where(l => string.Equals(l.KeycloakUsername, trimmed, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrEmpty(l.KeycloakEmail) && string.Equals(l.KeycloakEmail, trimmed, StringComparison.OrdinalIgnoreCase)))
            .Take(2)
            .ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    /// <summary>
    /// Consumes the single-use initial-password window of a user, lock-free. Returns true exactly
    /// once while the window is open.
    /// </summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="nowUtc">The current time.</param>
    /// <returns>Whether the caller now owns the window.</returns>
    public bool TryConsumeInitialPasswordWindow(Guid jellyfinUserId, DateTime nowUtc)
    {
        if (!IsInitialPasswordWindowOpen(jellyfinUserId, nowUtc))
        {
            return false;
        }

        return _consumedInitialWindows.TryAdd(jellyfinUserId, 0);
    }

    /// <summary>Whether the initial-password window is open and unused, lock-free.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="nowUtc">The current time.</param>
    /// <returns>Whether it is open.</returns>
    public bool IsInitialPasswordWindowOpen(Guid jellyfinUserId, DateTime nowUtc)
    {
        var link = GetByJellyfinUserId(jellyfinUserId);
        return link?.InitialPasswordDeadlineUtc is { } deadline
            && deadline > nowUtc
            && !_consumedInitialWindows.ContainsKey(jellyfinUserId);
    }

    /// <summary>Adds a link. Fails if either side is already linked.</summary>
    /// <param name="link">The link.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task AddAsync(LinkRecord link, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(link);
        if (link.JellyfinUserId == Guid.Empty || string.IsNullOrWhiteSpace(link.KeycloakSub))
        {
            throw new ArgumentException("A link needs both a Jellyfin user id and a Keycloak id.", nameof(link));
        }

        await MutateAllAsync(
            links =>
            {
                if (links.Any(l => l.JellyfinUserId == link.JellyfinUserId))
                {
                    throw new InvalidOperationException("This Jellyfin user is already linked.");
                }

                if (links.Any(l => string.Equals(l.KeycloakSub, link.KeycloakSub, StringComparison.Ordinal)))
                {
                    throw new InvalidOperationException("This Keycloak user is already linked to another Jellyfin user.");
                }

                var copy = link.Clone();
                copy.Revision = NextRevision();
                links.Add(copy);
                return true;
            },
            cancellationToken).ConfigureAwait(false);
        _consumedInitialWindows.TryRemove(link.JellyfinUserId, out _);
    }

    /// <summary>Updates one link in place. Returns false when the user is not linked.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="mutate">The change (applied to a private copy).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Whether a link was updated.</returns>
    public Task<bool> UpdateAsync(Guid jellyfinUserId, Action<LinkRecord> mutate, CancellationToken cancellationToken)
        => UpdateCoreAsync(jellyfinUserId, mutate, false, cancellationToken);

    /// <summary>
    /// Applies an intent change (flags, provider switch, suspension, revert) and bumps the link's
    /// <see cref="LinkRecord.Revision"/>, so any action planned against the old revision is refused.
    /// Plugin-internal bookkeeping (observations, deadlines, Seerr ids) uses <see cref="UpdateAsync"/>.
    /// </summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="mutate">The change.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Whether the link existed.</returns>
    public Task<bool> ReviseAsync(Guid jellyfinUserId, Action<LinkRecord> mutate, CancellationToken cancellationToken)
        => UpdateCoreAsync(jellyfinUserId, mutate, true, cancellationToken);

    private async Task<bool> UpdateCoreAsync(Guid jellyfinUserId, Action<LinkRecord> mutate, bool bumpRevision, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(mutate);
        var found = false;
        await MutateAllAsync(
            links =>
            {
                var index = links.FindIndex(l => l.JellyfinUserId == jellyfinUserId);
                if (index < 0)
                {
                    return false;
                }

                var copy = links[index].Clone();
                var revision = copy.Revision;
                mutate(copy);
                copy.JellyfinUserId = jellyfinUserId;
                copy.Revision = bumpRevision ? NextRevision() : revision;
                links[index] = copy;
                found = true;
                return true;
            },
            cancellationToken).ConfigureAwait(false);
        return found;
    }

    /// <summary>Removes a link. Returns the removed link, or null.</summary>
    /// <param name="jellyfinUserId">The Jellyfin user id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The removed link.</returns>
    public async Task<LinkRecord?> RemoveAsync(Guid jellyfinUserId, CancellationToken cancellationToken)
    {
        LinkRecord? removed = null;
        await MutateAllAsync(
            links =>
            {
                var index = links.FindIndex(l => l.JellyfinUserId == jellyfinUserId);
                if (index < 0)
                {
                    return false;
                }

                removed = links[index];
                links.RemoveAt(index);
                return true;
            },
            cancellationToken).ConfigureAwait(false);
        _consumedInitialWindows.TryRemove(jellyfinUserId, out _);
        return removed;
    }

    // Strictly increasing within the process and seeded from the clock, so it stays monotonic across restarts.
    private long NextRevision()
    {
        var next = Math.Max(_lastRevision + 1, DateTime.UtcNow.Ticks);
        _lastRevision = next;
        return next;
    }

    private async Task MutateAllAsync(Func<List<LinkRecord>, bool> mutate, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var working = _snapshot.Links.Select(l => l.Clone()).ToList();
            if (!mutate(working))
            {
                return;
            }

            var file = new LinkFile { Links = working.OrderBy(l => l.LinkedAtUtc).ToList() };
            await AtomicJsonFile.WriteAsync(_path, file, ownerOnly: true, cancellationToken).ConfigureAwait(false);
            _snapshot = new Snapshot(file.Links);
        }
        finally
        {
            _gate.Release();
        }
    }

    private List<LinkRecord> LoadFromDisk()
    {
        try
        {
            var file = AtomicJsonFile.Read<LinkFile>(_path);
            if (file is null)
            {
                return new List<LinkRecord>();
            }

            if (file.SchemaVersion > LinkFile.CurrentSchemaVersion)
            {
                _logger.LogWarning("KeycloakSync: links.json schema {Version} is newer than this plugin understands; reading best effort.", file.SchemaVersion);
            }

            return file.Links ?? new List<LinkRecord>();
        }
        catch (Exception ex)
        {
            // Fail closed: with no links nobody can sign in through Keycloak, but nobody gets the wrong account.
            _logger.LogError(ex, "KeycloakSync: could not read {Path}. Keycloak sign-in is unavailable until it is fixed.", _path);
            return new List<LinkRecord>();
        }
    }

    private sealed class Snapshot
    {
        public Snapshot(List<LinkRecord> links)
        {
            Links = links.AsReadOnly();
            ByUser = new Dictionary<Guid, LinkRecord>();
            BySub = new Dictionary<string, LinkRecord>(StringComparer.Ordinal);
            foreach (var link in links)
            {
                ByUser.TryAdd(link.JellyfinUserId, link);
                if (!string.IsNullOrEmpty(link.KeycloakSub))
                {
                    BySub.TryAdd(link.KeycloakSub, link);
                }
            }
        }

        public IReadOnlyList<LinkRecord> Links { get; }

        public Dictionary<Guid, LinkRecord> ByUser { get; }

        public Dictionary<string, LinkRecord> BySub { get; }
    }
}
