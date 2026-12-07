package fr.fraserv.keycloak.mediabridge;

import org.jboss.logging.Logger;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Fire-and-forget signed webhook delivery. One daemon worker thread, a bounded
 * queue (overflow is dropped and logged; the Jellyfin plugin's reconciler covers
 * gaps), 5s connect and request timeouts, and at most 3 attempts per delivery.
 * Never blocks the calling Keycloak request thread.
 */
final class WebhookDispatcher implements AutoCloseable {

    private static final Logger LOG = Logger.getLogger(WebhookDispatcher.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final int QUEUE_CAPACITY = 512;
    private static final int MAX_ATTEMPTS = 3;
    private static final long[] BACKOFF_MILLIS = {0L, 1_000L, 4_000L};
    private static final AtomicInteger THREAD_SEQ = new AtomicInteger();
    private static final long DRAIN_SECONDS = 3L;

    private final URI url;
    private final String secret;
    private final HttpClient client;
    private final ThreadPoolExecutor executor;

    private WebhookDispatcher(URI url, String secret) {
        this.url = url;
        this.secret = secret;
        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "media-bridge-webhook-" + THREAD_SEQ.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
        this.executor = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(QUEUE_CAPACITY), tf, new ThreadPoolExecutor.AbortPolicy());
        this.client = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /** @return a dispatcher, or null when no webhook URL/secret is configured */
    static WebhookDispatcher create(MediaBridgeConfig config) {
        if (config.webhookUrl() == null) {
            return null;
        }
        if (config.webhookSecret() == null) {
            LOG.error("media-bridge: MEDIA_BRIDGE_WEBHOOK_URL is set but MEDIA_BRIDGE_WEBHOOK_SECRET is not; "
                    + "webhooks disabled (refusing to send unsigned payloads)");
            return null;
        }
        URI uri;
        try {
            uri = URI.create(config.webhookUrl());
        } catch (IllegalArgumentException e) {
            LOG.errorf("media-bridge: invalid webhook URL, webhooks disabled: %s", e.getMessage());
            return null;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (!scheme.equals("https") && !scheme.equals("http")) {
            LOG.errorf("media-bridge: webhook URL must be http(s), webhooks disabled");
            return null;
        }
        if (scheme.equals("http")) {
            LOG.warn("media-bridge: webhook URL uses plain http; only use this on a private network");
        }
        return new WebhookDispatcher(uri, config.webhookSecret());
    }

    void dispatch(Map<String, Object> payload) {
        String deliveryId = String.valueOf(payload.get("deliveryId"));
        String eventType = String.valueOf(payload.get("eventType"));
        String body;
        try {
            body = JsonSerialization.writeValueAsString(payload);
        } catch (IOException e) {
            LOG.errorf(e, "media-bridge: could not serialize webhook %s", deliveryId);
            return;
        }
        try {
            executor.execute(() -> deliver(deliveryId, eventType, body));
        } catch (RejectedExecutionException e) {
            LOG.warnf("media-bridge: webhook queue full or closed, dropped delivery %s (%s)", deliveryId, eventType);
        }
    }

    private void deliver(String deliveryId, String eventType, String body) {
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            if (!sleep(BACKOFF_MILLIS[attempt - 1])) {
                return;
            }
            long ts = System.currentTimeMillis() / 1000L;
            HttpRequest request = HttpRequest.newBuilder(url)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "keycloak-media-bridge/" + MediaBridgeResourceProviderFactory.VERSION)
                    .header("X-KC-Signature", WebhookSigner.sign(secret, ts, body))
                    .header("X-KC-Timestamp", Long.toString(ts))
                    .header("X-KC-Delivery-Id", deliveryId)
                    .header("X-KC-Event-Type", eventType)
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            try {
                HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
                int status = response.statusCode();
                if (status >= 200 && status < 300) {
                    LOG.debugf("media-bridge: delivered %s (%s) -> %d", deliveryId, eventType, status);
                    return;
                }
                if (status != 429 && status < 500) {
                    LOG.warnf("media-bridge: webhook %s (%s) rejected with HTTP %d, not retrying",
                            deliveryId, eventType, status);
                    return;
                }
                LOG.warnf("media-bridge: webhook %s (%s) attempt %d got HTTP %d", deliveryId, eventType, attempt, status);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (IOException | RuntimeException e) {
                LOG.warnf("media-bridge: webhook %s (%s) attempt %d failed: %s",
                        deliveryId, eventType, attempt, e.toString());
            }
        }
        LOG.errorf("media-bridge: giving up on webhook %s (%s) after %d attempts", deliveryId, eventType, MAX_ATTEMPTS);
    }

    private static boolean sleep(long millis) {
        if (millis <= 0) {
            return true;
        }
        try {
            Thread.sleep(millis);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /**
     * Stops accepting deliveries, lets queued ones drain for up to
     * {@value #DRAIN_SECONDS} s, then interrupts the worker and logs how many
     * deliveries were dropped (the plugin's reconciler covers them).
     */
    @Override
    public void close() {
        executor.shutdown();
        boolean drained = false;
        try {
            drained = executor.awaitTermination(DRAIN_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!drained) {
            List<Runnable> dropped = executor.shutdownNow();
            LOG.warnf("media-bridge: webhook dispatcher did not drain within %ds; dropped %d queued deliveries"
                    + " (one in-flight delivery may also be interrupted)", DRAIN_SECONDS, dropped.size());
        }
        client.shutdownNow();
    }
}
