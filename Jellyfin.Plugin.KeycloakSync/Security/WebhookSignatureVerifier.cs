using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>Outcome of verifying a webhook delivery.</summary>
public readonly record struct WebhookVerification(bool IsValid, string? Error)
{
    /// <summary>A success.</summary>
    public static WebhookVerification Ok => new(true, null);

    /// <summary>Creates a failure.</summary>
    /// <param name="error">The reason.</param>
    /// <returns>The result.</returns>
    public static WebhookVerification Fail(string error) => new(false, error);
}

/// <summary>Outcome of reserving a delivery id.</summary>
public enum DeliveryReservation
{
    /// <summary>The id was unseen and is now reserved.</summary>
    Reserved,

    /// <summary>The id was already accepted within the replay window.</summary>
    Duplicate
}

/// <summary>Outcome of <see cref="WebhookSignatureVerifier.TryAdmitDelivery"/>.</summary>
public enum DeliveryAdmission
{
    /// <summary>The id was unseen; the work was admitted and the id is now committed.</summary>
    Admitted,

    /// <summary>The id was already committed (admitted) within the replay window: acknowledge without work.</summary>
    Duplicate,

    /// <summary>The admission callback refused (queue full): nothing is committed, the sender must retry.</summary>
    Rejected
}

/// <summary>
/// Verifies Guard SPI webhooks exactly as <c>WebhookSigner.java</c> signs them:
/// <c>X-KC-Signature: sha256=&lt;hex HMAC-SHA256(secret, "{X-KC-Timestamp}.{rawBody}")&gt;</c>, compared with
/// <see cref="CryptographicOperations.FixedTimeEquals"/>; the epoch-seconds timestamp must be within
/// ±60 s. Delivery ids are tracked separately (<see cref="TryReserveDelivery"/>) so an id is only consumed
/// once the delivery has been validated <em>and</em> admitted to the work queue.
/// </summary>
public sealed class WebhookSignatureVerifier
{
    /// <summary>Timestamp header (epoch seconds).</summary>
    public const string TimestampHeader = "X-KC-Timestamp";

    /// <summary>Delivery id header.</summary>
    public const string DeliveryHeader = "X-KC-Delivery-Id";

    /// <summary>Signature header.</summary>
    public const string SignatureHeader = "X-KC-Signature";

    /// <summary>Event type header.</summary>
    public const string EventTypeHeader = "X-KC-Event-Type";

    /// <summary>The mandatory signature prefix.</summary>
    public const string SignaturePrefix = "sha256=";

    /// <summary>Allowed clock skew.</summary>
    public static readonly TimeSpan MaxSkew = TimeSpan.FromSeconds(60);

    /// <summary>Replay window (covers the whole ±60 s acceptance window plus margin).</summary>
    public static readonly TimeSpan ReplayWindow = TimeSpan.FromSeconds(180);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly object _admissionGate = new();
    private readonly TimeProvider _time;

    /// <summary>Initializes a new instance of the <see cref="WebhookSignatureVerifier"/> class.</summary>
    /// <param name="time">Clock.</param>
    public WebhookSignatureVerifier(TimeProvider time)
    {
        _time = time;
    }

    /// <summary>Computes the header value a sender must send: <c>sha256=</c> + lower-case hex.</summary>
    /// <param name="secret">The shared secret.</param>
    /// <param name="timestamp">The timestamp header value.</param>
    /// <param name="rawBody">The exact body bytes.</param>
    /// <returns>The signature header value.</returns>
    public static string ComputeSignature(string secret, string timestamp, ReadOnlySpan<byte> rawBody)
    {
        var prefix = Encoding.UTF8.GetBytes(timestamp + ".");
        var message = new byte[prefix.Length + rawBody.Length];
        prefix.CopyTo(message, 0);
        rawBody.CopyTo(message.AsSpan(prefix.Length));
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), message);
        return SignaturePrefix + Convert.ToHexStringLower(mac);
    }

    /// <summary>Verifies the signature and timestamp of one delivery. Does not touch the replay cache.</summary>
    /// <param name="secret">The shared secret.</param>
    /// <param name="timestamp">Timestamp header (epoch seconds).</param>
    /// <param name="signature">Signature header (<c>sha256=</c> + hex).</param>
    /// <param name="rawBody">The exact body bytes.</param>
    /// <returns>The outcome.</returns>
    public WebhookVerification VerifySignature(string? secret, string? timestamp, string? signature, ReadOnlySpan<byte> rawBody)
    {
        if (string.IsNullOrEmpty(secret))
        {
            return WebhookVerification.Fail("webhook secret is not configured");
        }

        if (string.IsNullOrWhiteSpace(timestamp) || string.IsNullOrWhiteSpace(signature))
        {
            return WebhookVerification.Fail("missing signature headers");
        }

        if (!long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
        {
            return WebhookVerification.Fail("timestamp is not epoch seconds");
        }

        DateTimeOffset sent;
        try
        {
            sent = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
        catch (ArgumentOutOfRangeException)
        {
            return WebhookVerification.Fail("timestamp out of range");
        }

        if ((_time.GetUtcNow() - sent).Duration() > MaxSkew)
        {
            return WebhookVerification.Fail("timestamp outside the ±60 s window");
        }

        var provided = signature.Trim();
        if (!provided.StartsWith(SignaturePrefix, StringComparison.Ordinal))
        {
            return WebhookVerification.Fail("signature must start with sha256=");
        }

        var hex = provided[SignaturePrefix.Length..];
        if (hex.Length != 64)
        {
            return WebhookVerification.Fail("signature is not a SHA-256 hex digest");
        }

        byte[] providedBytes;
        try
        {
            providedBytes = Convert.FromHexString(hex);
        }
        catch (FormatException)
        {
            return WebhookVerification.Fail("signature is not hex");
        }

        var expected = Convert.FromHexString(ComputeSignature(secret, timestamp, rawBody)[SignaturePrefix.Length..]);
        return CryptographicOperations.FixedTimeEquals(expected, providedBytes)
            ? WebhookVerification.Ok
            : WebhookVerification.Fail("signature mismatch");
    }

    /// <summary>
    /// Atomically deduplicates and admits one delivery: under one lock, an already committed id is a
    /// <see cref="DeliveryAdmission.Duplicate"/>; otherwise <paramref name="admit"/> runs (it must not
    /// block, e.g. a non-blocking queue write) and the id is committed only if it returns true. A
    /// concurrent duplicate can therefore never be acknowledged while the first copy is still being
    /// admitted, nor after its admission failed.
    /// </summary>
    /// <param name="deliveryId">The delivery id.</param>
    /// <param name="admit">Non-blocking admission (returns false when the work could not be queued).</param>
    /// <returns>The outcome.</returns>
    public DeliveryAdmission TryAdmitDelivery(string deliveryId, Func<bool> admit)
    {
        ArgumentException.ThrowIfNullOrEmpty(deliveryId);
        ArgumentNullException.ThrowIfNull(admit);
        lock (_admissionGate)
        {
            var now = _time.GetUtcNow();
            Prune(now);
            if (_seen.ContainsKey(deliveryId))
            {
                return DeliveryAdmission.Duplicate;
            }

            if (!admit())
            {
                return DeliveryAdmission.Rejected;
            }

            _seen[deliveryId] = now + ReplayWindow;
            return DeliveryAdmission.Admitted;
        }
    }

    /// <summary>Reserves a delivery id for the replay window; reports a duplicate when it is already reserved.</summary>
    /// <param name="deliveryId">The delivery id.</param>
    /// <returns>The outcome.</returns>
    public DeliveryReservation TryReserveDelivery(string deliveryId)
    {
        ArgumentException.ThrowIfNullOrEmpty(deliveryId);
        lock (_admissionGate)
        {
            var now = _time.GetUtcNow();
            Prune(now);
            return _seen.TryAdd(deliveryId, now + ReplayWindow) ? DeliveryReservation.Reserved : DeliveryReservation.Duplicate;
        }
    }

    /// <summary>Releases a reservation (the delivery was not admitted, so the sender's retry must be accepted).</summary>
    /// <param name="deliveryId">The delivery id.</param>
    public void ReleaseDelivery(string deliveryId)
    {
        if (!string.IsNullOrEmpty(deliveryId))
        {
            lock (_admissionGate)
            {
                _seen.TryRemove(deliveryId, out _);
            }
        }
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var pair in _seen)
        {
            if (pair.Value <= now)
            {
                _seen.TryRemove(pair.Key, out _);
            }
        }
    }
}
