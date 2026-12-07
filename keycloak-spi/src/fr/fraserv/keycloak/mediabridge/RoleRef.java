package fr.fraserv.keycloak.mediabridge;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RoleContainerModel;
import org.keycloak.models.RoleModel;

import java.util.Objects;

/**
 * Typed role identity: a realm role ({@code clientId == null}) or a client role
 * ({@code clientId}, {@code name}). Realm and client roles never share a namespace,
 * so the realm role {@code jellyfin-user} and the client role
 * {@code someclient/jellyfin-user} are different identities.
 *
 * <p>Configuration strings use {@code roleName} for realm roles and
 * {@code clientId/roleName} for client roles (split on the first {@code /}).
 */
public record RoleRef(String clientId, String name) {

    public RoleRef {
        Objects.requireNonNull(name, "name");
    }

    public static RoleRef realm(String name) {
        return new RoleRef(null, name);
    }

    public static RoleRef client(String clientId, String name) {
        return new RoleRef(Objects.requireNonNull(clientId, "clientId"), name);
    }

    /** Parses {@code role} or {@code clientId/role}; returns null for blank or malformed input. */
    public static RoleRef parse(String value) {
        if (value == null) {
            return null;
        }
        String v = value.trim();
        if (v.isEmpty()) {
            return null;
        }
        int slash = v.indexOf('/');
        if (slash < 0) {
            return realm(v);
        }
        String clientId = v.substring(0, slash);
        String role = v.substring(slash + 1);
        if (clientId.isEmpty() || role.isEmpty()) {
            return null;
        }
        return client(clientId, role);
    }

    public static RoleRef of(RoleModel role) {
        if (!role.isClientRole()) {
            return realm(role.getName());
        }
        RoleContainerModel container = role.getContainer();
        String clientId = container instanceof ClientModel c ? c.getClientId() : role.getContainerId();
        return client(String.valueOf(clientId), role.getName());
    }

    public boolean isClientRole() {
        return clientId != null;
    }

    /** {@code roleName} or {@code clientId/roleName}; display only, never used for matching. */
    public String display() {
        return clientId == null ? name : clientId + "/" + name;
    }

    @Override
    public String toString() {
        return (clientId == null ? "realm:" : "client:") + display();
    }
}
