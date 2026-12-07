using System;
using System.Collections.Concurrent;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>
/// Short-lived, in-memory echo suppression. When the plugin itself creates or deletes a Jellyfin
/// user (or mutates a Keycloak user), the resulting Jellyfin event or Keycloak Admin Event must not
/// be processed again as if an admin had made the change. Lock-free.
/// </summary>
public sealed class SyncSuppressionRegistry
{
    /// <summary>Default suppression lifetime.</summary>
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromMinutes(2);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;

    /// <summary>Initializes a new instance of the <see cref="SyncSuppressionRegistry"/> class.</summary>
    /// <param name="time">Clock.</param>
    public SyncSuppressionRegistry(TimeProvider time)
    {
        _time = time;
    }

    /// <summary>Suppresses create events about a Jellyfin user.</summary>
    /// <param name="jellyfinUserId">The user id.</param>
    /// <param name="ttl">Lifetime (default 2 minutes).</param>
    public void SuppressJellyfinCreate(Guid jellyfinUserId, TimeSpan? ttl = null) => Add("jf:create:" + jellyfinUserId.ToString("N"), ttl);

    /// <summary>Suppresses create events about a Jellyfin username (before the id is known).</summary>
    /// <param name="username">The username.</param>
    /// <param name="ttl">Lifetime.</param>
    public void SuppressJellyfinCreateUsername(string username, TimeSpan? ttl = null) => Add("jfname:create:" + username.ToUpperInvariant(), ttl);

    /// <summary>Suppresses delete events about a Jellyfin user.</summary>
    /// <param name="jellyfinUserId">The user id.</param>
    /// <param name="ttl">Lifetime (default 2 minutes).</param>
    public void SuppressJellyfinDelete(Guid jellyfinUserId, TimeSpan? ttl = null) => Add("jf:delete:" + jellyfinUserId.ToString("N"), ttl);

    /// <summary>Suppresses delete events about a Jellyfin username.</summary>
    /// <param name="username">The username.</param>
    /// <param name="ttl">Lifetime.</param>
    public void SuppressJellyfinDeleteUsername(string username, TimeSpan? ttl = null) => Add("jfname:delete:" + username.ToUpperInvariant(), ttl);

    /// <summary>Suppresses events about a Keycloak user.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="ttl">Lifetime.</param>
    public void SuppressKeycloakUser(string sub, TimeSpan? ttl = null) => Add("kc:" + sub, ttl);

    /// <summary>Whether create events about this Jellyfin user are suppressed.</summary>
    /// <param name="jellyfinUserId">The user id.</param>
    /// <param name="username">The username, if known.</param>
    /// <returns>Whether suppressed.</returns>
    public bool IsJellyfinCreateSuppressed(Guid jellyfinUserId, string? username = null)
        => IsActive("jf:create:" + jellyfinUserId.ToString("N"))
           || (!string.IsNullOrEmpty(username) && IsActive("jfname:create:" + username.ToUpperInvariant()));

    /// <summary>Whether delete events about this Jellyfin user are suppressed.</summary>
    /// <param name="jellyfinUserId">The user id.</param>
    /// <param name="username">The username, if known.</param>
    /// <returns>Whether suppressed.</returns>
    public bool IsJellyfinDeleteSuppressed(Guid jellyfinUserId, string? username = null)
        => IsActive("jf:delete:" + jellyfinUserId.ToString("N"))
           || (!string.IsNullOrEmpty(username) && IsActive("jfname:delete:" + username.ToUpperInvariant()));

    /// <summary>Whether events about this Keycloak user are suppressed.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <returns>Whether suppressed.</returns>
    public bool IsKeycloakUserSuppressed(string sub) => IsActive("kc:" + sub);

    private void Add(string key, TimeSpan? ttl)
    {
        _entries[key] = _time.GetUtcNow() + (ttl ?? DefaultTtl);
        Prune();
    }

    private bool IsActive(string key)
    {
        if (!_entries.TryGetValue(key, out var expires))
        {
            return false;
        }

        if (expires > _time.GetUtcNow())
        {
            return true;
        }

        _entries.TryRemove(key, out _);
        return false;
    }

    private void Prune()
    {
        if (_entries.Count < 256)
        {
            return;
        }

        var now = _time.GetUtcNow();
        foreach (var pair in _entries)
        {
            if (pair.Value <= now)
            {
                _entries.TryRemove(pair.Key, out _);
            }
        }
    }
}
