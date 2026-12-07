package fr.fraserv.keycloak.mediabridge;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Maps Keycloak events to the normalized webhook {@code eventType} the Jellyfin
 * plugin consumes, and builds payloads. Pure functions over strings so they can be
 * tested without a Keycloak runtime.
 */
public final class WebhookEvents {

    public static final String USER_CREATED = "USER_CREATED";
    public static final String USER_UPDATED = "USER_UPDATED";
    public static final String USER_DELETED = "USER_DELETED";
    public static final String USER_ROLES_CHANGED = "USER_ROLES_CHANGED";
    public static final String USER_GROUPS_CHANGED = "USER_GROUPS_CHANGED";
    public static final String USER_PASSWORD_CHANGED = "USER_PASSWORD_CHANGED";
    public static final String STRUCTURE_CHANGED = "STRUCTURE_CHANGED";

    public static final String KIND_ADMIN = "admin";
    public static final String KIND_USER = "user";
    public static final String KIND_BRIDGE = "bridge";

    static final Set<String> ADMIN_RESOURCE_TYPES = Set.of(
            "USER", "REALM_ROLE_MAPPING", "CLIENT_ROLE_MAPPING", "GROUP_MEMBERSHIP",
            "GROUP", "REALM_ROLE", "CLIENT_ROLE", "REALM", "CLIENT");

    private static final Pattern USER_PATH = Pattern.compile("^/?users/([^/]+)(/.*)?$");

    private WebhookEvents() {
    }

    public record Classification(String eventType, String userId, boolean requiresFullReconcile) {
    }

    /** @return null when the admin event is not relevant to the bridge */
    public static Classification classifyAdmin(String resourceType, String operationType, String resourcePath) {
        if (resourceType == null || !ADMIN_RESOURCE_TYPES.contains(resourceType)) {
            return null;
        }
        String userId = null;
        String subPath = "";
        if (resourcePath != null) {
            Matcher m = USER_PATH.matcher(resourcePath);
            if (m.matches()) {
                userId = m.group(1);
                subPath = m.group(2) == null ? "" : m.group(2);
            }
        }

        switch (resourceType) {
            case "USER": {
                if (userId == null) {
                    return new Classification(STRUCTURE_CHANGED, null, true);
                }
                if ("CREATE".equals(operationType) && subPath.isEmpty()) {
                    return new Classification(USER_CREATED, userId, false);
                }
                if ("DELETE".equals(operationType) && subPath.isEmpty()) {
                    return new Classification(USER_DELETED, userId, false);
                }
                if (subPath.startsWith("/reset-password")) {
                    return new Classification(USER_PASSWORD_CHANGED, userId, false);
                }
                return new Classification(USER_UPDATED, userId, false);
            }
            case "REALM_ROLE_MAPPING":
            case "CLIENT_ROLE_MAPPING":
                return userId != null
                        ? new Classification(USER_ROLES_CHANGED, userId, false)
                        : new Classification(STRUCTURE_CHANGED, null, true); // group role mappings etc.
            case "GROUP_MEMBERSHIP":
                return userId != null
                        ? new Classification(USER_GROUPS_CHANGED, userId, false)
                        : new Classification(STRUCTURE_CHANGED, null, true);
            default: // GROUP, REALM_ROLE, CLIENT_ROLE, REALM (default roles/groups), CLIENT
                return new Classification(STRUCTURE_CHANGED, null, true);
        }
    }

    /**
     * @param credentialType value of the {@code credential_type} event detail, may be null
     * @return null when the user event is not relevant to the bridge
     */
    public static Classification classifyUserEvent(String eventType, String userId, String credentialType) {
        if (eventType == null) {
            return null;
        }
        switch (eventType) {
            case "DELETE_ACCOUNT":
                return new Classification(USER_DELETED, userId, false);
            case "UPDATE_PROFILE":
            case "UPDATE_EMAIL":
            case "VERIFY_EMAIL":
                return userId == null ? null : new Classification(USER_UPDATED, userId, false);
            case "UPDATE_PASSWORD":
                return new Classification(USER_PASSWORD_CHANGED, userId, false);
            case "UPDATE_CREDENTIAL":
                return "password".equals(credentialType)
                        ? new Classification(USER_PASSWORD_CHANGED, userId, false)
                        : null;
            default:
                return null;
        }
    }

    /**
     * Payload body (without transport headers). Field order is stable. Never contains
     * passwords or admin-event representations.
     */
    public static Map<String, Object> payload(String deliveryId, String kind, Classification c,
                                              String realmId, String realmName,
                                              String sourceEventId, String sourceEventType,
                                              String resourcePath, long occurredAtMillis,
                                              String actorClientId, String actorUserId) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("deliveryId", deliveryId);
        p.put("source", "keycloak-media-bridge");
        p.put("version", MediaBridgeResourceProviderFactory.VERSION);
        p.put("kind", kind);
        p.put("eventType", c.eventType());
        p.put("userId", c.userId());
        p.put("requiresFullReconcile", c.requiresFullReconcile());
        p.put("realmId", realmId);
        p.put("realm", realmName);
        p.put("sourceEventId", sourceEventId);
        p.put("sourceEventType", sourceEventType);
        p.put("resourcePath", resourcePath);
        p.put("occurredAt", occurredAtMillis);
        Map<String, Object> actor = new LinkedHashMap<>();
        actor.put("clientId", actorClientId);
        actor.put("userId", actorUserId);
        p.put("actor", actor);
        return p;
    }
}
