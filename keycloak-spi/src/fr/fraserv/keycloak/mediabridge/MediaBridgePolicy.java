package fr.fraserv.keycloak.mediabridge;

import org.keycloak.models.GroupModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * Server-side double-security invariant. A user may be mutated through the bridge
 * only when ALL of these hold:
 * <ul>
 *   <li>the user exists, is enabled, is not federated and is not a service account;</li>
 *   <li>the user is a member of the managed group, matched by exact full path
 *       (directly or through one of its subgroups);</li>
 *   <li>every group the user belongs to, ancestors included, is an allowed group,
 *       matched by exact full path;</li>
 *   <li>no effective role is privileged ({@code realm-management/*}, realm {@code admin},
 *       realm {@code create-realm}; in the master realm also every {@code *-realm} client);</li>
 *   <li>after removing the allowed media roles themselves and the expanded
 *       {@code default-roles-<realm>} baseline, no effective realm or client role remains.</li>
 * </ul>
 *
 * <p>Role identities are typed ({@link RoleRef}): realm roles and client roles never
 * share a namespace. The privileged check runs <em>before</em> either subtraction, so
 * neither a misconfigured {@code MEDIA_BRIDGE_ALLOWED_ROLES} nor a polluted default role
 * can ever make a privileged user eligible. Allowed roles are subtracted by themselves
 * only; whatever a composite allowed role pulls in still counts.
 *
 * <p>Traversal is never silently truncated: a group parent cycle or an ancestor chain
 * deeper than {@value #MAX_GROUP_DEPTH}, and a composite role graph larger than
 * {@value #MAX_EFFECTIVE_ROLES} roles, make the user ineligible (fail closed). Composite
 * role cycles are a valid graph and are de-duplicated by role id.
 */
public final class MediaBridgePolicy {

    public static final String USER_NOT_FOUND = "USER_NOT_FOUND";
    public static final String USER_DISABLED = "USER_DISABLED";
    public static final String FEDERATED_USER = "FEDERATED_USER";
    public static final String SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String NOT_IN_MANAGED_GROUP = "NOT_IN_MANAGED_GROUP";
    public static final String GROUP_HIERARCHY_INVALID = "GROUP_HIERARCHY_INVALID";
    public static final String NON_MEDIA_GROUP = "NON_MEDIA_GROUP";
    public static final String ROLE_GRAPH_TOO_LARGE = "ROLE_GRAPH_TOO_LARGE";
    public static final String NON_MEDIA_REALM_ROLE = "NON_MEDIA_REALM_ROLE";
    public static final String NON_MEDIA_CLIENT_ROLE = "NON_MEDIA_CLIENT_ROLE";

    static final String REALM_MANAGEMENT_CLIENT = "realm-management";
    static final String MASTER_REALM = "master";
    static final Set<String> PRIVILEGED_REALM_ROLES = Set.of("admin", "create-realm");

    static final int MAX_GROUP_DEPTH = 256;
    static final int MAX_EFFECTIVE_ROLES = 10_000;

    private final MediaBridgeConfig config;

    public MediaBridgePolicy(MediaBridgeConfig config) {
        this.config = config;
    }

    /** Detailed audit used for API representations and audit logs. */
    public record Audit(boolean inManagedGroup,
                        List<String> groups,
                        List<String> effectiveRealmRoles,
                        List<String> effectiveClientRoles,
                        EligibilityResult result) {
    }

    /** Thrown when a traversal guard trips; callers turn it into a refusal. */
    static final class TraversalException extends Exception {
        private static final long serialVersionUID = 1L;

        TraversalException(String message) {
            super(message, null, false, false);
        }
    }

    public EligibilityResult evaluate(RealmModel realm, UserModel user) {
        return audit(realm, user).result();
    }

    public Audit audit(RealmModel realm, UserModel user) {
        if (user == null) {
            return new Audit(false, List.of(), List.of(), List.of(),
                    EligibilityResult.fromReasons(List.of(USER_NOT_FOUND)));
        }

        List<String> accountReasons = new ArrayList<>();
        if (!user.isEnabled()) {
            accountReasons.add(USER_DISABLED);
        }
        if (user.getFederationLink() != null) {
            accountReasons.add(FEDERATED_USER + ":" + user.getFederationLink());
        }
        if (user.getServiceAccountClientLink() != null) {
            accountReasons.add(SERVICE_ACCOUNT);
        }

        // Groups: direct memberships plus every ancestor, keyed by group id, each with
        // its exact full-path segments.
        List<String> hierarchyReasons = new ArrayList<>();
        Map<String, GroupNode> groups = new LinkedHashMap<>();
        for (GroupModel direct : toList(user.getGroupsStream())) {
            if (direct == null) {
                continue;
            }
            List<GroupModel> chain;
            try {
                chain = ancestry(direct);
            } catch (TraversalException e) {
                hierarchyReasons.add(GROUP_HIERARCHY_INVALID + ":" + safeId(direct));
                continue;
            }
            // chain = [direct, parent, ..., top-level]; segments of chain[i] = names of chain[i..] reversed.
            for (int i = 0; i < chain.size(); i++) {
                GroupModel g = chain.get(i);
                if (groups.containsKey(groupKey(g))) {
                    continue;
                }
                List<String> segments = new ArrayList<>(chain.size() - i);
                for (int j = chain.size() - 1; j >= i; j--) {
                    segments.add(String.valueOf(chain.get(j).getName()));
                }
                groups.put(groupKey(g), new GroupNode(g, List.copyOf(segments)));
            }
        }

        List<String> managedSegments = config.managedGroupSegments();
        List<List<String>> allowedSegments = config.allowedGroupSegments();
        boolean inManagedGroup = false;
        List<String> groupReasons = new ArrayList<>();
        for (GroupNode node : groups.values()) {
            if (managedSegments != null && managedSegments.equals(node.segments())) {
                inManagedGroup = true;
            }
            if (!allowedSegments.contains(node.segments())) {
                groupReasons.add(NON_MEDIA_GROUP + ":" + node.path());
            }
        }

        // Effective roles: user mappings + all group (and ancestor) mappings, expanded.
        List<RoleModel> roots = new ArrayList<>(toList(user.getRoleMappingsStream()));
        for (GroupNode node : groups.values()) {
            roots.addAll(toList(node.group().getRoleMappingsStream()));
        }
        List<String> roleGuardReasons = new ArrayList<>();
        Map<String, RoleModel> effective;
        Set<String> baselineIds;
        try {
            effective = expand(roots);
            RoleModel defaultRole = realm == null ? null : realm.getDefaultRole();
            baselineIds = defaultRole == null ? Set.of() : expand(List.of(defaultRole)).keySet();
        } catch (TraversalException e) {
            roleGuardReasons.add(ROLE_GRAPH_TOO_LARGE);
            effective = Map.of();
            baselineIds = Set.of();
        }

        TreeSet<String> effectiveRealm = new TreeSet<>();
        TreeSet<String> effectiveClient = new TreeSet<>();
        TreeSet<String> remainingRealm = new TreeSet<>();
        TreeSet<String> remainingClient = new TreeSet<>();
        for (Map.Entry<String, RoleModel> e : effective.entrySet()) {
            RoleRef ref = RoleRef.of(e.getValue());
            boolean client = ref.isClientRole();
            (client ? effectiveClient : effectiveRealm).add(ref.display());

            // Hard block first: neither the allowlist nor the baseline can excuse these.
            if (isPrivileged(ref, realm)) {
                (client ? remainingClient : remainingRealm).add(ref.display());
                continue;
            }
            if (config.allowedRoleRefs().contains(ref)) {
                continue;
            }
            if (baselineIds.contains(e.getKey())) {
                continue;
            }
            (client ? remainingClient : remainingRealm).add(ref.display());
        }

        List<String> reasons = new ArrayList<>(accountReasons);
        if (!inManagedGroup) {
            reasons.add(NOT_IN_MANAGED_GROUP + ":" + config.managedGroup());
        }
        reasons.addAll(hierarchyReasons);
        reasons.addAll(groupReasons);
        reasons.addAll(roleGuardReasons);
        remainingRealm.forEach(r -> reasons.add(NON_MEDIA_REALM_ROLE + ":" + r));
        remainingClient.forEach(r -> reasons.add(NON_MEDIA_CLIENT_ROLE + ":" + r));

        List<String> groupPaths = new ArrayList<>(groups.size());
        groups.values().forEach(n -> groupPaths.add(n.path()));
        return new Audit(inManagedGroup,
                List.copyOf(groupPaths),
                List.copyOf(effectiveRealm),
                List.copyOf(effectiveClient),
                EligibilityResult.fromReasons(reasons));
    }

    /** True when a role may be requested/granted through the bridge: allowlisted and not privileged. */
    public boolean isAllowedRole(RoleRef ref, RealmModel realm) {
        return ref != null && !isPrivileged(ref, realm) && config.allowedRoleRefs().contains(ref);
    }

    /**
     * Roles that can never be subtracted: every {@code realm-management} client role,
     * the realm roles {@code admin} and {@code create-realm}, and, in the master realm,
     * every role of a {@code <realm>-realm} admin client.
     */
    public static boolean isPrivileged(RoleRef ref, RealmModel realm) {
        if (ref == null) {
            return true;
        }
        if (!ref.isClientRole()) {
            return PRIVILEGED_REALM_ROLES.contains(ref.name());
        }
        if (REALM_MANAGEMENT_CLIENT.equals(ref.clientId())) {
            return true;
        }
        return realm != null && MASTER_REALM.equals(realm.getName()) && ref.clientId().endsWith("-realm");
    }

    /**
     * Recursively expands composites, keyed by role id. Composite cycles are valid and
     * de-duplicated; a graph larger than {@link #MAX_EFFECTIVE_ROLES} fails closed.
     */
    static Map<String, RoleModel> expand(List<RoleModel> roots) throws TraversalException {
        Map<String, RoleModel> out = new LinkedHashMap<>();
        Deque<RoleModel> todo = new ArrayDeque<>();
        roots.stream().filter(r -> r != null).forEach(todo::add);
        while (!todo.isEmpty()) {
            RoleModel role = todo.poll();
            if (out.putIfAbsent(roleKey(role), role) != null) {
                continue;
            }
            if (out.size() > MAX_EFFECTIVE_ROLES) {
                throw new TraversalException("more than " + MAX_EFFECTIVE_ROLES + " effective roles");
            }
            if (role.isComposite()) {
                toList(role.getCompositesStream()).stream().filter(r -> r != null).forEach(todo::add);
            }
        }
        return out;
    }

    /** Stable identity of a role: its id, or its typed name when the id is unavailable. */
    static String roleKey(RoleModel role) {
        String id = role.getId();
        return id != null ? "id:" + id : "ref:" + RoleRef.of(role);
    }

    /**
     * {@code [group, parent, ..., top-level]}. Fails on a parent cycle (visited-id set)
     * or a chain deeper than {@link #MAX_GROUP_DEPTH}; never truncates silently.
     */
    static List<GroupModel> ancestry(GroupModel group) throws TraversalException {
        List<GroupModel> chain = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        for (GroupModel g = group; g != null; g = g.getParent()) {
            if (!visited.add(groupKey(g))) {
                throw new TraversalException("group parent cycle at " + safeId(g));
            }
            if (chain.size() >= MAX_GROUP_DEPTH) {
                throw new TraversalException("group ancestry deeper than " + MAX_GROUP_DEPTH);
            }
            chain.add(g);
        }
        return chain;
    }

    /** Exact full-path segments of a group, top-level first. */
    static List<String> groupSegments(GroupModel group) throws TraversalException {
        List<GroupModel> chain = ancestry(group);
        List<String> segments = new ArrayList<>(chain.size());
        for (GroupModel g : chain) {
            segments.add(String.valueOf(g.getName()));
        }
        Collections.reverse(segments);
        return List.copyOf(segments);
    }

    /** Display path, e.g. {@code /media/jellyfin-managed}. */
    static String displayPath(List<String> segments) {
        return "/" + String.join("/", segments);
    }

    private static String groupKey(GroupModel g) {
        String id = g.getId();
        return id != null ? id : "identity:" + System.identityHashCode(g);
    }

    private static String safeId(GroupModel g) {
        String id = g.getId();
        return id != null ? id : String.valueOf(g.getName());
    }

    private record GroupNode(GroupModel group, List<String> segments) {
        String path() {
            return displayPath(segments);
        }
    }

    private static <T> List<T> toList(Stream<T> stream) {
        return stream == null ? List.of() : stream.toList();
    }
}
