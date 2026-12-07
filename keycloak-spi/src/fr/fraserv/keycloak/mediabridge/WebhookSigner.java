package fr.fraserv.keycloak.mediabridge;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

/**
 * Webhook signature: {@code X-KC-Signature: sha256=<lowercase hex>} where the hex is
 * {@code HMAC-SHA256(key = UTF-8(secret), message = UTF-8(timestamp + "." + body))}
 * and {@code timestamp} is the exact {@code X-KC-Timestamp} header value (epoch seconds).
 */
public final class WebhookSigner {

    public static final String PREFIX = "sha256=";

    private WebhookSigner() {
    }

    public static String sign(String secret, long timestampEpochSeconds, String body) {
        return PREFIX + hmacSha256Hex(secret, timestampEpochSeconds + "." + body);
    }

    public static String hmacSha256Hex(String secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
