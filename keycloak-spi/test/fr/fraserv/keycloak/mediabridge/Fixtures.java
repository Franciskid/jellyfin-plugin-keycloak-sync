package fr.fraserv.keycloak.mediabridge;

import org.keycloak.models.ClientModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * In-memory Keycloak model built from dynamic proxies: only the methods the policy
 * reads are implemented, everything else returns a neutral default. This keeps the
 * tests independent of Keycloak adding methods to its model interfaces.
 */
final class Fixtures {

    private Fixtures() {
    }

    static final class Role {
        final String name;
        final Client client; // null for realm roles
        final List<Role> composites = new ArrayList<>();
        final String id = UUID.randomUUID().toString();
        RoleModel model;

        Role(String name, Client client) {
            this.name = name;
            this.client = client;
        }

        Role composite(Role... children) {
            composites.addAll(List.of(children));
            return this;
        }

        RoleModel model() {
            if (model == null) {
                model = stub(RoleModel.class, (m, a) -> switch (m.getName()) {
                    case "getName" -> name;
                    case "getId" -> id;
                    case "isClientRole" -> client != null;
                    case "isComposite" -> !composites.isEmpty();
                    case "getCompositesStream" -> composites.stream().map(Role::model);
                    case "getContainer" -> client == null ? null : client.model();
                    case "getContainerId" -> client == null ? "realm" : client.id;
                    default -> DEFAULT;
                });
            }
            return model;
        }
    }

    static final class Client {
        final String clientId;
        final String id = UUID.randomUUID().toString();
        ClientModel model;

        Client(String clientId) {
            this.clientId = clientId;
        }

        Role role(String name) {
            return new Role(name, this);
        }

        ClientModel model() {
            if (model == null) {
                model = stub(ClientModel.class, (m, a) -> switch (m.getName()) {
                    case "getClientId" -> clientId;
                    case "getId" -> id;
                    default -> DEFAULT;
                });
            }
            return model;
        }
    }

    static final class Group {
        final String name;
        Group parent; // mutable so tests can build an (invalid) parent cycle
        final List<Role> roles = new ArrayList<>();
        final String id = UUID.randomUUID().toString();
        GroupModel model;

        Group(String name, Group parent) {
            this.name = name;
            this.parent = parent;
        }

        Group roles(Role... r) {
            roles.addAll(List.of(r));
            return this;
        }

        GroupModel model() {
            if (model == null) {
                model = stub(GroupModel.class, (m, a) -> switch (m.getName()) {
                    case "getName" -> name;
                    case "getId" -> id;
                    case "getParent" -> parent == null ? null : parent.model();
                    case "getParentId" -> parent == null ? null : parent.id;
                    case "getRoleMappingsStream" -> roles.stream().map(Role::model);
                    default -> DEFAULT;
                });
            }
            return model;
        }
    }

    static final class User {
        boolean enabled = true;
        String federationLink;
        String serviceAccountClientLink;
        final List<Group> groups = new ArrayList<>();
        final List<Role> roles = new ArrayList<>();

        User groups(Group... g) {
            groups.addAll(List.of(g));
            return this;
        }

        User roles(Role... r) {
            roles.addAll(List.of(r));
            return this;
        }

        UserModel model() {
            return stub(UserModel.class, (m, a) -> switch (m.getName()) {
                case "isEnabled" -> enabled;
                case "getFederationLink" -> federationLink;
                case "getServiceAccountClientLink" -> serviceAccountClientLink;
                case "getGroupsStream" -> groups.stream().map(Group::model);
                case "getRoleMappingsStream" -> roles.stream().map(Role::model);
                case "getId" -> "user-id";
                case "getUsername" -> "alice";
                default -> DEFAULT;
            });
        }
    }

    /**
     * Stock-like realm: default-roles-homelab = offline_access, uma_authorization,
     * account/view-profile, account/manage-account (-> account/manage-account-links).
     */
    static final class Realm {
        final Client account = new Client("account");
        final Client realmManagement = new Client("realm-management");
        final Client grafana = new Client("grafana");

        final Role offlineAccess = new Role("offline_access", null);
        final Role umaAuthorization = new Role("uma_authorization", null);
        final Role manageAccountLinks = account.role("manage-account-links");
        final Role viewProfile = account.role("view-profile");
        final Role manageAccount = account.role("manage-account").composite(manageAccountLinks);
        final Role defaultRoles = new Role("default-roles-homelab", null)
                .composite(offlineAccess, umaAuthorization, viewProfile, manageAccount);

        final Role jellyfinUser = new Role("jellyfin-user", null);
        final Role seerrUser = new Role("seerr-user", null);
        final Role cameraUsers = new Role("camera-users", null);
        final Role mediaAdmin = new Role("media-admin", null);
        final Role manageUsers = realmManagement.role("manage-users");
        final Role viewUsers = realmManagement.role("view-users");
        final Role grafanaAdmin = grafana.role("admin");

        final Group managed = new Group("jellyfin-managed", null);
        final Group family = new Group("family", null);
        final Group cameras = new Group("cameras", null).roles(cameraUsers);

        String name = "homelab";

        RealmModel model() {
            return stub(RealmModel.class, (m, a) -> switch (m.getName()) {
                case "getDefaultRole" -> defaultRoles.model();
                case "getName" -> name;
                case "getId" -> "realm-id";
                default -> DEFAULT;
            });
        }

        /** A typical eligible media user. */
        User mediaUser() {
            return new User().groups(managed).roles(defaultRoles, jellyfinUser, seerrUser);
        }
    }

    // ------------------------------------------------------------------ proxy plumbing

    static final Object DEFAULT = new Object();

    @FunctionalInterface
    interface Handler {
        Object handle(Method method, Object[] args) throws Throwable;
    }

    @SuppressWarnings("unchecked")
    static <T> T stub(Class<T> type, Handler handler) {
        InvocationHandler ih = (proxy, method, args) -> {
            if (method.getParameterCount() == 1 && method.getName().equals("equals")) {
                return proxy == args[0];
            }
            if (method.getParameterCount() == 0 && method.getName().equals("hashCode")) {
                return System.identityHashCode(proxy);
            }
            if (method.getParameterCount() == 0 && method.getName().equals("toString")) {
                return "stub(" + type.getSimpleName() + ")";
            }
            Object result = handler.handle(method, args);
            return result == DEFAULT ? defaultValue(method.getReturnType()) : result;
        };
        return (T) Proxy.newProxyInstance(Fixtures.class.getClassLoader(), new Class<?>[]{type}, ih);
    }

    static Object defaultValue(Class<?> t) {
        if (t == boolean.class) return false;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == short.class) return (short) 0;
        if (t == byte.class) return (byte) 0;
        if (t == char.class) return (char) 0;
        if (t == float.class) return 0f;
        if (t == double.class) return 0d;
        if (t == Stream.class) return Stream.empty();
        if (t == List.class || t == Collection.class) return List.of();
        if (t == Set.class) return Set.of();
        if (t == Map.class) return Map.of();
        return null;
    }
}
