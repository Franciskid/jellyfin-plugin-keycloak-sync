using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Storage;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Api;

/// <summary>
/// Receives signed events from the Keycloak Guard SPI. Anonymous at the HTTP layer. Order of checks:
/// valid <c>X-KC-Signature</c> (HMAC-SHA256 over <c>"{X-KC-Timestamp}.{rawBody}"</c>) and a timestamp within
/// ±60 s; body <c>deliveryId</c>/<c>eventType</c> equal to the headers, <c>realm</c> equal to the
/// configured realm and, once the immutable realm id is pinned, <c>realmId</c> equal to it; then ONE
/// atomic step deduplicates and admits (a committed duplicate is 204; a full queue is 503 and commits
/// nothing, so a concurrent copy of the same id is never acknowledged before — or without — a successful
/// admission). Webhooks only <em>trigger</em> a re-read of Keycloak — the payload itself is
/// never trusted for a decision (except confirming a deletion that a fresh 404 also confirms).
/// </summary>
[ApiController]
[Route("KeycloakSync/Webhook")]
[AllowAnonymous]
public class KeycloakWebhookController : ControllerBase
{
    /// <summary>Maximum accepted body size.</summary>
    public const int MaxBodyBytes = 64 * 1024;

    private readonly WebhookSignatureVerifier _verifier;
    private readonly SecretStore _secrets;
    private readonly InboundSyncService _inbound;
    private readonly BackgroundWorkQueue _queue;
    private readonly SyncStateStore _state;
    private readonly AuditLogStore _audit;
    private readonly ILogger<KeycloakWebhookController> _logger;

    /// <summary>Initializes a new instance of the <see cref="KeycloakWebhookController"/> class.</summary>
    /// <param name="verifier">Signature verifier.</param>
    /// <param name="secrets">Secrets.</param>
    /// <param name="inbound">Inbound sync.</param>
    /// <param name="queue">Background queue.</param>
    /// <param name="state">Sync state (pinned realm id).</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="logger">Logger.</param>
    public KeycloakWebhookController(WebhookSignatureVerifier verifier, SecretStore secrets, InboundSyncService inbound, BackgroundWorkQueue queue, SyncStateStore state, AuditLogStore audit, ILogger<KeycloakWebhookController> logger)
    {
        _verifier = verifier;
        _secrets = secrets;
        _inbound = inbound;
        _queue = queue;
        _state = state;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>Accepts one event.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>204 when accepted (or a duplicate); 400 for an invalid body; 401 for a bad signature; 404 when webhooks are off; 503 when the queue is full.</returns>
    [HttpPost]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status413PayloadTooLarge)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public async Task<ActionResult> Receive(CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        var secret = _secrets.Get(SecretKind.WebhookHmacSecret);
        if (!config.EnableWebhooks || string.IsNullOrEmpty(secret))
        {
            return NotFound();
        }

        if (Request.ContentLength is > MaxBodyBytes)
        {
            return StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        byte[] body;
        using (var buffer = new MemoryStream())
        {
            var chunk = new byte[8192];
            int read;
            while ((read = await Request.Body.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxBodyBytes)
                {
                    return StatusCode(StatusCodes.Status413PayloadTooLarge);
                }

                buffer.Write(chunk, 0, read);
            }

            body = buffer.ToArray();
        }

        var headers = Request.Headers;
        var deliveryHeader = headers[WebhookSignatureVerifier.DeliveryHeader].ToString();
        var eventTypeHeader = headers[WebhookSignatureVerifier.EventTypeHeader].ToString();

        // 1. Authenticity and freshness.
        var verification = _verifier.VerifySignature(
            secret,
            headers[WebhookSignatureVerifier.TimestampHeader].ToString(),
            headers[WebhookSignatureVerifier.SignatureHeader].ToString(),
            body);
        if (!verification.IsValid)
        {
            _logger.LogWarning("KeycloakSync: rejected webhook from {Remote}: {Error}", HttpContext.Connection.RemoteIpAddress, verification.Error);
            _audit.WriteThrottled(HttpContext.Connection.RemoteIpAddress?.ToString() ?? "?", "webhook.rejected", "Rejected webhook from " + (HttpContext.Connection.RemoteIpAddress?.ToString() ?? "?") + ": " + verification.Error + " (repeats within a minute are not logged).");
            return Unauthorized();
        }

        // 2. The signed body must agree with the headers and the configured realm.
        KeycloakWebhookEvent? evt;
        try
        {
            evt = JsonSerializer.Deserialize<KeycloakWebhookEvent>(body, HttpHelpers.Json);
        }
        catch (JsonException)
        {
            return BadRequest();
        }

        var problem = evt is null ? "empty body" : evt.Validate();
        if (problem is null && !string.Equals(evt!.DeliveryId, deliveryHeader, StringComparison.Ordinal))
        {
            problem = "body deliveryId does not match " + WebhookSignatureVerifier.DeliveryHeader;
        }

        if (problem is null && !string.Equals(evt!.EventType, eventTypeHeader, StringComparison.Ordinal))
        {
            problem = "body eventType does not match " + WebhookSignatureVerifier.EventTypeHeader;
        }

        if (problem is null && !string.Equals(evt!.Realm, config.Realm?.Trim(), StringComparison.Ordinal))
        {
            problem = "webhook is for realm '" + evt.Realm + "'";
        }

        if (problem is null && _state.LoadError is null)
        {
            // The realm NAME can be reused by a recreated realm; the immutable id cannot.
            var pinnedRealmId = (await _state.GetSnapshotAsync(cancellationToken).ConfigureAwait(false)).PinnedRealmId;
            if (!string.IsNullOrEmpty(pinnedRealmId) && !string.Equals(evt!.RealmId, pinnedRealmId, StringComparison.Ordinal))
            {
                problem = "webhook realmId '" + evt.RealmId + "' does not match the pinned realm id";
            }
        }

        if (problem is not null)
        {
            _audit.Write("webhook.invalid", "Signed webhook refused: " + problem, "warning");
            return BadRequest();
        }

        // 3+4. Deduplication and admission in one atomic step: 204 only for an admitted (or already
        // committed) id; a full queue is 503 and commits nothing, so the sender's retry is accepted.
        var accepted = evt!;
        var deliveryId = accepted.DeliveryId!;
        switch (_verifier.TryAdmitDelivery(deliveryId, () => _queue.TryEnqueue("webhook", ct => _inbound.HandleWebhookAsync(accepted, ct))))
        {
            case DeliveryAdmission.Admitted:
            case DeliveryAdmission.Duplicate:
                return NoContent();
            default:
                _audit.Write("webhook.deferred", "Background queue full; webhook refused with 503 so Keycloak retries it.", "warning");
                return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
}
