package fr.fraserv.keycloak.mediabridge;

import org.keycloak.Config;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/**
 * Media-bridge settings. Each value is resolved in this order:
 * <ol>
 *   <li>Keycloak SPI option, e.g. {@code --spi-realm-restapi-extension--media-bridge--client-id}
 *       or {@code --spi-events-listener--media-bridge-events--webhook-url};</li>
 *   <li>environment variable, e.g. {@code MEDIA_BRIDGE_CLIENT_ID};</li>
 *   <li>built-in default.</li>
 * </ol>
 * The managed group is always part of the allowed groups.
 *
 * <p>Roles are parsed into typed {@link RoleRef}s ({@code role} = realm role,
 * {@code clientId/role} = client role). Groups are normalized to exact full paths:
 * a bare name {@code jellyfin-managed} means the top-level group
 * {@code /jellyfin-managed}, never a same-named group at another depth.
 */
public final class MediaBridgeConfig {

    public static final String DEFAULT_CLIENT_ID = "jellyfin-bridge";
    public static final String DEFAULT_MANAGED_GROUP = "jellyfin-managed";
    public static final String DEFAULT_ALLOWED_ROLES = "jellyfin-user,seerr-user";

    private final String clientId;
    private final String managedGroup;
    private final Set<String> allowedRoles;
    private final Set<String> allowedGroups;
    private final Set<RoleRef> allowedRoleRefs;
    private final List<String> managedGroupSegments;
    private final List<List<String>> allowedGroupSegments;
    private final String webhookUrl;
    private final String webhookSecret;

    public MediaBridgeConfig(String clientId, String managedGroup, Set<String> allowedRoles,
                             Set<String> allowedGroups, String webhookUrl, String webhookSecret) {
        this.clientId = blankToDefault(clientId, DEFAULT_CLIENT_ID);
        this.managedGroup = blankToDefault(managedGroup, DEFAULT_MANAGED_GROUP);
        this.allowedRoles = Collections.unmodifiableSet(new LinkedHashSet<>(allowedRoles));
        LinkedHashSet<String> groups = new LinkedHashSet<>(allowedGroups);
        groups.add(this.managedGroup);
        this.allowedGroups = Collections.unmodifiableSet(groups);

        LinkedHashSet<RoleRef> refs = new LinkedHashSet<>();
        for (String r : this.allowedRoles) {
            RoleRef ref = RoleRef.parse(r);
            if (ref != null) {
                refs.add(ref);
            }
        }
        this.allowedRoleRefs = Collections.unmodifiableSet(refs);

        this.managedGroupSegments = pathSegments(this.managedGroup);
        List<List<String>> paths = new ArrayList<>();
        for (String g : groups) {
            List<String> segments = pathSegments(g);
            if (segments != null && !paths.contains(segments)) {
                paths.add(segments);
            }
        }
        this.allowedGroupSegments = Collections.unmodifiableList(paths);
        this.webhookUrl = blankToNull(webhookUrl);
        this.webhookSecret = blankToNull(webhookSecret);
    }

    public static MediaBridgeConfig load(Config.Scope scope) {
        return load(key -> {
            if (scope == null) {
                return null;
            }
            String kebab = scope.get(key);
            return kebab != null ? kebab : scope.get(kebabToCamel(key));
        }, System::getenv);
    }

    /**
     * @param spi  lookup by kebab-case SPI option name ({@code client-id})
     * @param env  lookup by environment variable name ({@code MEDIA_BRIDGE_CLIENT_ID})
     */
    public static MediaBridgeConfig load(Function<String, String> spi, Function<String, String> env) {
        String managedGroup = resolve(spi, env, "managed-group", DEFAULT_MANAGED_GROUP);
        return new MediaBridgeConfig(
                resolve(spi, env, "client-id", DEFAULT_CLIENT_ID),
                managedGroup,
                splitCsv(resolve(spi, env, "allowed-roles", DEFAULT_ALLOWED_ROLES)),
                splitCsv(resolve(spi, env, "allowed-groups", managedGroup)),
                resolve(spi, env, "webhook-url", null),
                resolve(spi, env, "webhook-secret", null));
    }

    static String resolve(Function<String, String> spi, Function<String, String> env, String key, String def) {
        String value = spi == null ? null : blankToNull(spi.apply(key));
        if (value == null && env != null) {
            value = blankToNull(env.apply("MEDIA_BRIDGE_" + key.toUpperCase().replace('-', '_')));
        }
        return value == null ? def : value.trim();
    }

    static Set<String> splitCsv(String csv) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (csv != null) {
            Arrays.stream(csv.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .forEach(out::add);
        }
        return out;
    }

    /**
     * Normalizes a configured group to its full-path segments: {@code jellyfin-managed}
     * and {@code /jellyfin-managed} both become {@code [jellyfin-managed]},
     * {@code /media/kids/} becomes {@code [media, kids]}. Returns null for a malformed
     * path (empty, or an empty segment such as {@code /a//b}); such entries match nothing.
     */
    static List<String> pathSegments(String configured) {
        if (configured == null) {
            return null;
        }
        String p = configured.trim();
        if (p.startsWith("/")) {
            p = p.substring(1);
        }
        if (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        if (p.isEmpty()) {
            return null;
        }
        List<String> out = new ArrayList<>();
        for (String segment : p.split("/", -1)) {
            if (segment.isEmpty()) {
                return null;
            }
            out.add(segment);
        }
        return List.copyOf(out);
    }

    private static String kebabToCamel(String key) {
        StringBuilder sb = new StringBuilder();
        boolean upper = false;
        for (char c : key.toCharArray()) {
            if (c == '-') {
                upper = true;
            } else {
                sb.append(upper ? Character.toUpperCase(c) : c);
                upper = false;
            }
        }
        return sb.toString();
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }

    private static String blankToDefault(String s, String def) {
        return s == null || s.isBlank() ? def : s.trim();
    }

    public String clientId() {
        return clientId;
    }

    public String managedGroup() {
        return managedGroup;
    }

    public Set<String> allowedRoles() {
        return allowedRoles;
    }

    public Set<String> allowedGroups() {
        return allowedGroups;
    }

    /** Typed allowlist. Privileged roles in it are ignored by {@link MediaBridgePolicy}. */
    public Set<RoleRef> allowedRoleRefs() {
        return allowedRoleRefs;
    }

    /** Exact full-path segments of the managed group, or null when misconfigured. */
    public List<String> managedGroupSegments() {
        return managedGroupSegments;
    }

    /** Exact full-path segments of every allowed group (managed group included). */
    public List<List<String>> allowedGroupSegments() {
        return allowedGroupSegments;
    }

    /** Normalized full path of the managed group, e.g. {@code /jellyfin-managed}. */
    public String managedGroupPath() {
        return managedGroupSegments == null ? managedGroup : "/" + String.join("/", managedGroupSegments);
    }

    public String webhookUrl() {
        return webhookUrl;
    }

    public String webhookSecret() {
        return webhookSecret;
    }

    public boolean webhookConfigured() {
        return webhookUrl != null && webhookSecret != null;
    }

    @Override
    public String toString() {
        return "MediaBridgeConfig{clientId=" + clientId
                + ", managedGroup=" + managedGroup
                + ", allowedRoles=" + allowedRoles
                + ", allowedGroups=" + allowedGroups
                + ", webhookUrl=" + (webhookUrl == null ? "<unset>" : webhookUrl)
                + ", webhookSecret=" + (webhookSecret == null ? "<unset>" : "<redacted>")
                + "}";
    }
}
