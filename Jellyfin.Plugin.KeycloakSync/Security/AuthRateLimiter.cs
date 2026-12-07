using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>Outcome of a rate-limit check.</summary>
public readonly record struct RateLimitDecision(bool Allowed, string? Reason, TimeSpan RetryAfter)
{
    /// <summary>An allowing decision.</summary>
    public static RateLimitDecision Allow => new(true, null, TimeSpan.Zero);
}

/// <summary>
/// Per-identity and per-client-IP sliding-window limiter in front of every ROPC call. Keycloak's
/// brute-force detector counts failures per user (not per IP), so without this an attacker hammering
/// one name through Jellyfin could lock that Keycloak account out of every other service; and
/// Jellyfin itself serializes unknown names on one <c>Guid.Empty</c> lock.
/// <para>Check-and-record of both budgets happens atomically under one lock (never held across I/O),
/// so concurrent attempts cannot all pass a budget of N. Identifiers are canonicalized (trimmed,
/// Unicode NFKC, upper-invariant) so spelling variants share one budget.</para>
/// </summary>
public sealed class AuthRateLimiter
{
    private readonly Dictionary<string, Queue<DateTimeOffset>> _windows = new(StringComparer.Ordinal);
    private readonly object _gate = new();
    private readonly TimeProvider _time;
    private long _checks;

    /// <summary>Initializes a new instance of the <see cref="AuthRateLimiter"/> class.</summary>
    /// <param name="time">Clock.</param>
    public AuthRateLimiter(TimeProvider time)
    {
        _time = time;
    }

    /// <summary>Canonicalizes an identifier (username, email or Keycloak id).</summary>
    /// <param name="identifier">The identifier.</param>
    /// <returns>The canonical form.</returns>
    public static string Canonicalize(string? identifier)
        => (identifier ?? string.Empty).Trim().Normalize(NormalizationForm.FormKC).ToUpperInvariant();

    /// <summary>
    /// Records an attempt if both budgets allow it. A refused attempt is not recorded, so a flood
    /// does not extend the lockout forever.
    /// </summary>
    /// <param name="username">The identifier (the linked Keycloak id when known, else the typed name).</param>
    /// <param name="clientIp">The client IP, if known.</param>
    /// <param name="perUsername">Identity budget.</param>
    /// <param name="perIp">IP budget.</param>
    /// <param name="window">Window length.</param>
    /// <returns>The decision.</returns>
    public RateLimitDecision TryAcquire(string? username, string? clientIp, int perUsername, int perIp, TimeSpan window)
    {
        var userKey = "u:" + Canonicalize(username);
        var ipKey = string.IsNullOrWhiteSpace(clientIp) ? null : "ip:" + clientIp.Trim().ToUpperInvariant();
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            if (++_checks % 512 == 0)
            {
                Prune(now, window);
            }

            var userWindow = Get(userKey);
            var userRetry = RetryAfter(userWindow, now, window, Math.Max(1, perUsername));
            if (userRetry > TimeSpan.Zero)
            {
                return new RateLimitDecision(false, "too many sign-in attempts for this account", userRetry);
            }

            Queue<DateTimeOffset>? ipWindow = null;
            if (ipKey is not null)
            {
                ipWindow = Get(ipKey);
                var ipRetry = RetryAfter(ipWindow, now, window, Math.Max(1, perIp));
                if (ipRetry > TimeSpan.Zero)
                {
                    return new RateLimitDecision(false, "too many sign-in attempts from this address", ipRetry);
                }
            }

            userWindow.Enqueue(now);
            ipWindow?.Enqueue(now);
            return RateLimitDecision.Allow;
        }
    }

    /// <summary>Clears the identity budget after a successful sign-in.</summary>
    /// <param name="username">The identifier.</param>
    public void Reset(string? username)
    {
        lock (_gate)
        {
            _windows.Remove("u:" + Canonicalize(username));
        }
    }

    private static TimeSpan RetryAfter(Queue<DateTimeOffset> hits, DateTimeOffset now, TimeSpan window, int budget)
    {
        Evict(hits, now, window);
        return hits.Count >= budget ? (hits.Peek() + window) - now : TimeSpan.Zero;
    }

    private static void Evict(Queue<DateTimeOffset> hits, DateTimeOffset now, TimeSpan window)
    {
        while (hits.Count > 0 && now - hits.Peek() >= window)
        {
            hits.Dequeue();
        }
    }

    private Queue<DateTimeOffset> Get(string key)
    {
        if (!_windows.TryGetValue(key, out var hits))
        {
            hits = new Queue<DateTimeOffset>();
            _windows[key] = hits;
        }

        return hits;
    }

    private void Prune(DateTimeOffset now, TimeSpan window)
    {
        foreach (var key in _windows.Keys.ToList())
        {
            var hits = _windows[key];
            Evict(hits, now, window);
            if (hits.Count == 0)
            {
                _windows.Remove(key);
            }
        }
    }
}
