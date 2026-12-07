package fr.fraserv.keycloak.mediabridge;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Framework-free test runner. Run with:
 * {@code java -cp test-classes:classes:<keycloak 26.7.2 jars> fr.fraserv.keycloak.mediabridge.TestRunner}
 * Exits non-zero on any failure.
 */
public final class TestRunner {

    private static int passed;
    private static int failed;

    public static void main(String[] args) {
        policyTests();
        hardeningTests();
        configTests();
        signerTests();
        eventTests();
        resourceTests();
        packagingTests();
        System.out.printf("media-bridge tests: %d passed, %d failed%n", passed, failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------ policy

    private static MediaBridgePolicy defaultPolicy() {
        return new MediaBridgePolicy(MediaBridgeConfig.load(k -> null, k -> null));
    }

    private static void policyTests() {
        System.out.println("MediaBridgePolicy");
        MediaBridgePolicy policy = defaultPolicy();

        {
            Fixtures.Realm r = new Fixtures.Realm();
            MediaBridgePolicy.Audit a = policy.audit(r.model(), r.mediaUser().model());
            check("happy path: managed group + jellyfin-user/seerr-user + default roles -> eligible",
                    a.result().eligible() && a.result().reasons().isEmpty() && a.inManagedGroup());
            check("happy path reports effective realm roles incl. defaults",
                    a.effectiveRealmRoles().containsAll(List.of(
                            "default-roles-homelab", "jellyfin-user", "offline_access", "seerr-user", "uma_authorization")));
            check("happy path reports expanded default client roles",
                    a.effectiveClientRoles().containsAll(List.of(
                            "account/manage-account", "account/manage-account-links", "account/view-profile")));
            check("happy path groups reported as paths", a.groups().equals(List.of("/jellyfin-managed")));
        }
        {
            EligibilityResult res = policy.evaluate(new Fixtures.Realm().model(), null);
            check("null user -> USER_NOT_FOUND", !res.eligible() && res.reasons().equals(List.of("USER_NOT_FOUND")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser();
            u.enabled = false;
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("disabled user -> USER_DISABLED", !res.eligible() && res.reasons().equals(List.of("USER_DISABLED")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser();
            u.federationLink = "ldap-provider-1";
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("federated user -> FEDERATED_USER:<link>",
                    !res.eligible() && res.reasons().equals(List.of("FEDERATED_USER:ldap-provider-1")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser();
            u.serviceAccountClientLink = "client-uuid";
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("service account -> SERVICE_ACCOUNT",
                    !res.eligible() && res.reasons().equals(List.of("SERVICE_ACCOUNT")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = new Fixtures.User().roles(r.defaultRoles, r.jellyfinUser);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("not in managed group -> NOT_IN_MANAGED_GROUP",
                    !res.eligible() && res.reasons().equals(List.of("NOT_IN_MANAGED_GROUP:jellyfin-managed")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().groups(r.family);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("extra non-media group without roles -> NON_MEDIA_GROUP:/family",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_GROUP:/family")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().groups(r.cameras);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("non-media group granting camera-users -> group + role refusals",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_GROUP:/cameras", "NON_MEDIA_REALM_ROLE:camera-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group sub = new Fixtures.Group("kids", r.managed);
            Fixtures.User u = new Fixtures.User().groups(sub).roles(r.defaultRoles, r.jellyfinUser);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("subgroup of managed group: in managed group via parent, subgroup itself not allowed",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_GROUP:/jellyfin-managed/kids")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group parent = new Fixtures.Group("admins", null).roles(r.manageUsers);
            Fixtures.Group nestedManaged = new Fixtures.Group("jellyfin-managed", parent);
            Fixtures.User u = new Fixtures.User().groups(nestedManaged).roles(r.defaultRoles, r.jellyfinUser);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("same-named group nested under privileged parent is NOT the managed group",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NOT_IN_MANAGED_GROUP:jellyfin-managed",
                            "NON_MEDIA_GROUP:/admins/jellyfin-managed",
                            "NON_MEDIA_GROUP:/admins",
                            "NON_MEDIA_CLIENT_ROLE:realm-management/manage-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().roles(r.cameraUsers);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("direct non-media realm role -> NON_MEDIA_REALM_ROLE",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_REALM_ROLE:camera-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role infra = new Fixtures.Role("infra-admin", null).composite(r.viewUsers);
            r.mediaAdmin.composite(infra);
            Fixtures.User u = r.mediaUser().roles(r.mediaAdmin);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("realm-management/* inherited through nested composite realm roles",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_REALM_ROLE:infra-admin",
                            "NON_MEDIA_REALM_ROLE:media-admin",
                            "NON_MEDIA_CLIENT_ROLE:realm-management/view-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.managed.roles(r.manageUsers);
            EligibilityResult res = policy.evaluate(r.model(), r.mediaUser().model());
            check("realm-management/manage-users granted via the managed group's own role mapping",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:realm-management/manage-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().roles(r.grafanaAdmin);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("direct client role on another client -> NON_MEDIA_CLIENT_ROLE",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_CLIENT_ROLE:grafana/admin")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.jellyfinUser.composite(r.manageUsers);
            EligibilityResult res = policy.evaluate(r.model(), r.mediaUser().model());
            check("allowed role made composite over manage-users -> composite children still refused",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:realm-management/manage-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.defaultRoles.composite(r.viewUsers, r.cameraUsers);
            EligibilityResult res = policy.evaluate(r.model(), r.mediaUser().model());
            check("default roles subtracted, but realm-management/* in default roles is never baseline",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:realm-management/view-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = new Fixtures.User().groups(r.managed);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("managed member with no roles at all -> eligible (nothing to subtract)", res.eligible());
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role a = new Fixtures.Role("loop-a", null);
            Fixtures.Role b = new Fixtures.Role("loop-b", null).composite(a);
            a.composite(b);
            Fixtures.User u = r.mediaUser().roles(a);
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("cyclic composites terminate and are reported",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_REALM_ROLE:loop-a", "NON_MEDIA_REALM_ROLE:loop-b")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().groups(r.cameras);
            u.enabled = false;
            u.serviceAccountClientLink = "x";
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("all reasons are reported together, account state first",
                    res.reasons().equals(List.of("USER_DISABLED", "SERVICE_ACCOUNT",
                            "NON_MEDIA_GROUP:/cameras", "NON_MEDIA_REALM_ROLE:camera-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = new Fixtures.User().groups(r.family).roles(r.defaultRoles);
            u.enabled = false;
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("NOT_IN_MANAGED_GROUP placed after account-state reasons",
                    res.reasons().equals(List.of("USER_DISABLED", "NOT_IN_MANAGED_GROUP:jellyfin-managed",
                            "NON_MEDIA_GROUP:/family")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Map<String, String> env = new HashMap<>();
            env.put("MEDIA_BRIDGE_ALLOWED_ROLES", "jellyfin-user,seerr-user,camera-users");
            env.put("MEDIA_BRIDGE_ALLOWED_GROUPS", "jellyfin-managed,/cameras");
            MediaBridgePolicy custom = new MediaBridgePolicy(MediaBridgeConfig.load(k -> null, env::get));
            EligibilityResult res = custom.evaluate(r.model(), r.mediaUser().groups(r.cameras).model());
            check("configured extra allowed role + group (by path) -> eligible", res.eligible());
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.User u = r.mediaUser().roles(r.account.role("manage-consent"));
            EligibilityResult res = policy.evaluate(r.model(), u.model());
            check("account client role outside default roles is not baseline",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_CLIENT_ROLE:account/manage-consent")));
        }
    }

    // ------------------------------------------------------------------ hardening

    private static MediaBridgePolicy policyWith(String allowedRoles, String allowedGroups, String managedGroup) {
        Map<String, String> env = new HashMap<>();
        if (allowedRoles != null) env.put("MEDIA_BRIDGE_ALLOWED_ROLES", allowedRoles);
        if (allowedGroups != null) env.put("MEDIA_BRIDGE_ALLOWED_GROUPS", allowedGroups);
        if (managedGroup != null) env.put("MEDIA_BRIDGE_MANAGED_GROUP", managedGroup);
        return new MediaBridgePolicy(MediaBridgeConfig.load(k -> null, env::get));
    }

    private static void hardeningTests() {
        System.out.println("MediaBridgePolicy hardening");
        MediaBridgePolicy misconfigured = policyWith(
                "jellyfin-user,seerr-user,realm-management/manage-users,admin,create-realm", null, null);

        // --- privileged roles are refused before the allowlist and the baseline are applied
        {
            Fixtures.Realm r = new Fixtures.Realm();
            EligibilityResult res = misconfigured.evaluate(r.model(), r.mediaUser().roles(r.manageUsers).model());
            check("realm-management/manage-users refused even when listed in allowedRoles",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:realm-management/manage-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role admin = new Fixtures.Role("admin", null);
            EligibilityResult res = misconfigured.evaluate(r.model(), r.mediaUser().roles(admin).model());
            check("realm role admin refused even when listed in allowedRoles",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_REALM_ROLE:admin")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role createRealm = new Fixtures.Role("create-realm", null);
            EligibilityResult res = misconfigured.evaluate(r.model(), r.mediaUser().roles(createRealm).model());
            check("realm role create-realm refused even when listed in allowedRoles",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_REALM_ROLE:create-realm")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.defaultRoles.composite(r.manageUsers);
            EligibilityResult res = misconfigured.evaluate(r.model(), r.mediaUser().model());
            check("privileged role both allowlisted and in default roles is still refused",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:realm-management/manage-users")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            check("isAllowedRole rejects privileged allowlist entries",
                    !misconfigured.isAllowedRole(RoleRef.parse("realm-management/manage-users"), r.model())
                            && !misconfigured.isAllowedRole(RoleRef.parse("admin"), r.model())
                            && !misconfigured.isAllowedRole(RoleRef.parse("create-realm"), r.model())
                            && misconfigured.isAllowedRole(RoleRef.parse("jellyfin-user"), r.model()));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.name = "master";
            Fixtures.Client homelabRealm = new Fixtures.Client("homelab-realm");
            Fixtures.User u = r.mediaUser().roles(homelabRealm.role("manage-users"));
            EligibilityResult res = policyWith("jellyfin-user,seerr-user,homelab-realm/manage-users", null, null)
                    .evaluate(r.model(), u.model());
            check("master realm: <realm>-realm admin client roles are privileged",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:homelab-realm/manage-users")));
        }

        // --- typed realm vs client roles
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Client someclient = new Fixtures.Client("someclient");
            Fixtures.User u = r.mediaUser().roles(someclient.role("jellyfin-user"));
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("client role someclient/jellyfin-user is not the realm role jellyfin-user",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_CLIENT_ROLE:someclient/jellyfin-user")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role slashRealmRole = new Fixtures.Role("someclient/jellyfin-user", null);
            Fixtures.User u = r.mediaUser().roles(slashRealmRole);
            EligibilityResult res = policyWith("jellyfin-user,seerr-user,someclient/jellyfin-user", null, null)
                    .evaluate(r.model(), u.model());
            check("realm role literally named 'someclient/jellyfin-user' does not match the client-role allowlist entry",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_REALM_ROLE:someclient/jellyfin-user")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Client someclient = new Fixtures.Client("someclient");
            Fixtures.User u = r.mediaUser().roles(someclient.role("jellyfin-user"));
            EligibilityResult res = policyWith("jellyfin-user,seerr-user,someclient/jellyfin-user", null, null)
                    .evaluate(r.model(), u.model());
            check("allowlisted client role someclient/jellyfin-user -> eligible", res.eligible());
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Role fakeAccount = new Fixtures.Role("account/view-profile", null);
            Fixtures.User u = r.mediaUser().roles(fakeAccount);
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("realm role named like a baseline client role is not baseline",
                    !res.eligible() && res.reasons().equals(List.of("NON_MEDIA_REALM_ROLE:account/view-profile")));
        }
        {
            check("RoleRef parsing is typed",
                    RoleRef.parse("jellyfin-user").equals(RoleRef.realm("jellyfin-user"))
                            && RoleRef.parse("c/r").equals(RoleRef.client("c", "r"))
                            && !RoleRef.parse("c/r").equals(RoleRef.realm("c/r"))
                            && RoleRef.parse("/r") == null && RoleRef.parse("c/") == null
                            && RoleRef.parse("  ") == null);
        }

        // --- exact group paths
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group other = new Fixtures.Group("other", null);
            Fixtures.Group shadow = new Fixtures.Group("jellyfin-managed", other);
            Fixtures.User u = new Fixtures.User().groups(shadow).roles(r.defaultRoles, r.jellyfinUser);
            MediaBridgePolicy.Audit a = defaultPolicy().audit(r.model(), u.model());
            check("shadow group /other/jellyfin-managed does not match /jellyfin-managed",
                    !a.inManagedGroup() && !a.result().eligible() && a.result().reasons().equals(List.of(
                            "NOT_IN_MANAGED_GROUP:jellyfin-managed",
                            "NON_MEDIA_GROUP:/other/jellyfin-managed",
                            "NON_MEDIA_GROUP:/other")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group other = new Fixtures.Group("other", null);
            Fixtures.Group shadow = new Fixtures.Group("jellyfin-managed", other);
            Fixtures.User u = r.mediaUser().groups(shadow);
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("real managed member also in a shadow group: shadow group (and its parent) are not allowed",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_GROUP:/other/jellyfin-managed", "NON_MEDIA_GROUP:/other")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group other = new Fixtures.Group("other", null);
            Fixtures.Group nestedCameras = new Fixtures.Group("cameras", other);
            Fixtures.User u = r.mediaUser().groups(nestedCameras);
            EligibilityResult res = policyWith(null, "jellyfin-managed,cameras", null).evaluate(r.model(), u.model());
            check("bare allowed group name 'cameras' means /cameras, not /other/cameras",
                    !res.eligible() && res.reasons().equals(List.of(
                            "NON_MEDIA_GROUP:/other/cameras", "NON_MEDIA_GROUP:/other")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group media = new Fixtures.Group("media", null);
            Fixtures.Group managedNested = new Fixtures.Group("jellyfin-managed", media);
            Fixtures.Group slashName = new Fixtures.Group("media/jellyfin-managed", null);
            MediaBridgePolicy nested = policyWith(null, null, "/media/jellyfin-managed");
            Fixtures.User good = new Fixtures.User().groups(managedNested).roles(r.defaultRoles, r.jellyfinUser);
            Fixtures.User bad = new Fixtures.User().groups(slashName).roles(r.defaultRoles, r.jellyfinUser);
            MediaBridgePolicy.Audit goodAudit = nested.audit(r.model(), good.model());
            MediaBridgePolicy.Audit badAudit = nested.audit(r.model(), bad.model());
            check("nested managed group /media/jellyfin-managed matched by exact path segments",
                    goodAudit.inManagedGroup()
                            && goodAudit.result().reasons().equals(List.of("NON_MEDIA_GROUP:/media")));
            check("top-level group literally named 'media/jellyfin-managed' is not /media/jellyfin-managed",
                    !badAudit.inManagedGroup() && !badAudit.result().eligible());
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group a = new Fixtures.Group("loop-a", null);
            Fixtures.Group b = new Fixtures.Group("loop-b", a);
            a.parent = b;
            Fixtures.User u = r.mediaUser().groups(b);
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("group parent cycle fails closed with GROUP_HIERARCHY_INVALID",
                    !res.eligible() && res.reasons().equals(List.of("GROUP_HIERARCHY_INVALID:" + b.id)));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            Fixtures.Group g = r.managed;
            for (int i = 0; i < MediaBridgePolicy.MAX_GROUP_DEPTH + 5; i++) {
                g = new Fixtures.Group("level-" + i, g);
            }
            Fixtures.User u = r.mediaUser().groups(g);
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("group ancestry deeper than the guard fails closed (no silent truncation)",
                    !res.eligible() && res.reasons().equals(List.of("GROUP_HIERARCHY_INVALID:" + g.id)));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            List<Fixtures.Role> chain = new ArrayList<>();
            for (int i = 0; i < MediaBridgePolicy.MAX_EFFECTIVE_ROLES + 5; i++) {
                chain.add(new Fixtures.Role("r" + i, null));
            }
            for (int i = 0; i + 1 < chain.size(); i++) {
                chain.get(i).composite(chain.get(i + 1));
            }
            Fixtures.User u = r.mediaUser().roles(chain.get(0));
            EligibilityResult res = defaultPolicy().evaluate(r.model(), u.model());
            check("composite role graph beyond the guard fails closed with ROLE_GRAPH_TOO_LARGE",
                    !res.eligible() && res.reasons().equals(List.of("ROLE_GRAPH_TOO_LARGE")));
        }
        {
            Fixtures.Realm r = new Fixtures.Realm();
            r.jellyfinUser.composite(r.seerrUser);
            r.seerrUser.composite(r.jellyfinUser);
            EligibilityResult res = defaultPolicy().evaluate(r.model(), r.mediaUser().model());
            check("composite cycle made only of allowed roles is a valid graph -> eligible", res.eligible());
        }
    }

    // ------------------------------------------------------------------ packaging

    // ------------------------------------------------------------------ REST resource contract

    private static void resourceTests() {
        System.out.println("MediaBridgeResourceProvider");
        Fixtures.Realm r = new Fixtures.Realm();

        check("classify: null user -> ABSENT (404 User not found)",
                MediaBridgeResourceProvider.classify(null) == MediaBridgeResourceProvider.Visibility.ABSENT);
        Fixtures.User sa = r.mediaUser();
        sa.serviceAccountClientLink = "client-uuid";
        check("classify: service account -> SERVICE_ACCOUNT (403, never 404)",
                MediaBridgeResourceProvider.classify(sa.model()) == MediaBridgeResourceProvider.Visibility.SERVICE_ACCOUNT);
        check("classify: regular user -> VISIBLE",
                MediaBridgeResourceProvider.classify(r.mediaUser().model()) == MediaBridgeResourceProvider.Visibility.VISIBLE);

        Map<String, Object> saBody = MediaBridgeResourceProvider.serviceAccountErrorBody();
        check("service-account refusal body is {error: Protected service account, reason: SERVICE_ACCOUNT}",
                List.copyOf(saBody.keySet()).equals(List.of("error", "reason"))
                        && "Protected service account".equals(saBody.get("error"))
                        && "SERVICE_ACCOUNT".equals(saBody.get("reason")));

        Map<String, Object> emptyFullSlice = MediaBridgeResourceProvider.pageEnvelope(100, 100, 100, true, List.of());
        check("page envelope field order: first, max, count, rawCount, hasMore, users",
                List.copyOf(emptyFullSlice.keySet()).equals(List.of("first", "max", "count", "rawCount", "hasMore", "users")));
        check("slice of only filtered service accounts: count 0 but rawCount 100 and hasMore true",
                Integer.valueOf(0).equals(emptyFullSlice.get("count"))
                        && Integer.valueOf(100).equals(emptyFullSlice.get("rawCount"))
                        && Boolean.TRUE.equals(emptyFullSlice.get("hasMore")));
        List<Map<String, Object>> one = List.of(Map.of("sub", "u1"));
        Map<String, Object> lastSlice = MediaBridgeResourceProvider.pageEnvelope(200, 100, 3, false, one);
        check("short raw slice ends paging (hasMore false), count reflects visible users",
                Integer.valueOf(1).equals(lastSlice.get("count"))
                        && Integer.valueOf(3).equals(lastSlice.get("rawCount"))
                        && Boolean.FALSE.equals(lastSlice.get("hasMore")));

        Map<String, Object> health = MediaBridgeResourceProvider.healthBody(
                r.model(), MediaBridgeConfig.load(k -> null, k -> null), true, false, true);
        check("health carries the immutable realmId right after realm and capabilities",
                "realm-id".equals(health.get("realmId")) && "homelab".equals(health.get("realm"))
                        && List.copyOf(health.keySet()).equals(List.of("status", "version", "realm", "realmId", "clientId",
                        "managedGroup", "managedGroupExists", "allowedRoles", "allowedGroups", "webhookConfigured",
                        "listenerEnabled", "adminEventsEnabled", "capabilities"))
                        && List.of("media-roles", "password-hash-import").equals(health.get("capabilities")));
        check("health status ok, flags passed through",
                "ok".equals(health.get("status")) && Boolean.TRUE.equals(health.get("managedGroupExists"))
                        && Boolean.FALSE.equals(health.get("webhookConfigured"))
                        && Boolean.TRUE.equals(health.get("listenerEnabled")));

        // Password hash migration validator tests
        String salt16 = java.util.Base64.getEncoder().encodeToString(new byte[16]);
        String hash64 = java.util.Base64.getEncoder().encodeToString(new byte[64]);
        MediaBridgeResourceProvider.ParsedPasswordHash okHash = MediaBridgeResourceProvider.parsePasswordHash(Map.of(
                "algorithm", "PBKDF2-SHA512", "iterations", 210000, "salt", salt16, "hash", hash64));
        check("parsePasswordHash accepts PBKDF2-SHA512 and normalizes algorithm lowercase",
                "pbkdf2-sha512".equals(okHash.algorithm()) && okHash.iterations() == 210000
                        && okHash.salt().length == 16 && hash64.equals(okHash.hashBase64()));
        check("parsePasswordHash accepts legacy pbkdf2 (SHA-1) with >=1000 iterations",
                "pbkdf2".equals(MediaBridgeResourceProvider.parsePasswordHash(Map.of(
                        "algorithm", "pbkdf2", "iterations", 1000, "salt", salt16, "hash",
                        java.util.Base64.getEncoder().encodeToString(new byte[32]))).algorithm()));
        checkPasswordHashRejected("rejects md5 algorithm", Map.of("algorithm", "md5", "iterations", 210000, "salt", salt16, "hash", hash64), null);
        checkPasswordHashRejected("rejects iterations below 1000", Map.of("algorithm", "pbkdf2-sha512", "iterations", 999, "salt", salt16, "hash", hash64), null);
        checkPasswordHashRejected("rejects DoS iterations above 5M", Map.of("algorithm", "pbkdf2-sha512", "iterations", 5_000_001, "salt", salt16, "hash", hash64), null);
        checkPasswordHashRejected("rejects short salt (<8 bytes)", Map.of("algorithm", "pbkdf2-sha512", "iterations", 210000,
                "salt", java.util.Base64.getEncoder().encodeToString(new byte[4]), "hash", hash64), null);
        checkPasswordHashRejected("rejects short hash (<16 bytes)", Map.of("algorithm", "pbkdf2-sha512", "iterations", 210000,
                "salt", salt16, "hash", java.util.Base64.getEncoder().encodeToString(new byte[8])), null);
        checkPasswordHashRejected("rejects invalid base64 without echoing secret", Map.of("algorithm", "pbkdf2-sha512", "iterations", 210000,
                "salt", "not-valid-base64!!!SECRET_SALT", "hash", hash64), "SECRET_SALT");
    }

    private static void checkPasswordHashRejected(String label, Object input, String forbiddenInError) {
        try {
            MediaBridgeResourceProvider.parsePasswordHash(input);
            check("parsePasswordHash " + label, false);
        } catch (IllegalArgumentException e) {
            boolean leaked = forbiddenInError != null && e.getMessage() != null && e.getMessage().contains(forbiddenInError);
            check("parsePasswordHash " + label, !leaked);
        }
    }

    private static void packagingTests() {
        System.out.println("Packaging");
        // Regression: @Provider makes Quarkus ArC CDI-instantiate the class and crash startup.
        check("MediaBridgeResourceProvider is NOT annotated @jakarta.ws.rs.ext.Provider",
                !MediaBridgeResourceProvider.class.isAnnotationPresent(jakarta.ws.rs.ext.Provider.class));
        Path beans = Path.of("src", "META-INF", "beans.xml");
        if (!Files.isDirectory(Path.of("src", "META-INF"))) {
            System.out.println("  SKIP beans.xml check (not run from the keycloak-spi directory)");
            return;
        }
        String xml;
        try {
            xml = Files.readString(beans, StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            xml = null;
        }
        check("src/META-INF/beans.xml exists with bean-discovery-mode=\"annotated\"",
                xml != null && xml.contains("bean-discovery-mode=\"annotated\""));
        Path built = Path.of("build", "classes", "META-INF", "beans.xml");
        if (Files.isDirectory(Path.of("build", "classes"))) {
            check("beans.xml copied into build/classes/META-INF", Files.isRegularFile(built));
        }
    }

    // ------------------------------------------------------------------ config

    private static void configTests() {
        System.out.println("MediaBridgeConfig");
        MediaBridgeConfig d = MediaBridgeConfig.load(k -> null, k -> null);
        check("defaults", d.clientId().equals("jellyfin-bridge")
                && d.managedGroup().equals("jellyfin-managed")
                && d.allowedRoles().equals(Set.of("jellyfin-user", "seerr-user"))
                && d.allowedGroups().equals(Set.of("jellyfin-managed"))
                && d.webhookUrl() == null && d.webhookSecret() == null && !d.webhookConfigured());

        Map<String, String> env = Map.of(
                "MEDIA_BRIDGE_CLIENT_ID", "env-client",
                "MEDIA_BRIDGE_MANAGED_GROUP", "media",
                "MEDIA_BRIDGE_ALLOWED_GROUPS", " family , ",
                "MEDIA_BRIDGE_WEBHOOK_URL", "https://jf.example/hook",
                "MEDIA_BRIDGE_WEBHOOK_SECRET", "s3cret");
        Map<String, String> spi = Map.of("client-id", "spi-client");
        MediaBridgeConfig c = MediaBridgeConfig.load(spi::get, env::get);
        check("SPI option beats env var", c.clientId().equals("spi-client"));
        check("env var used when no SPI option", c.managedGroup().equals("media"));
        check("managed group always allowed, CSV trimmed",
                c.allowedGroups().equals(Set.of("family", "media")));
        check("webhook configured", c.webhookConfigured());
        check("toString redacts secret", !c.toString().contains("s3cret") && c.toString().contains("<redacted>"));
        check("blank values fall back to defaults",
                MediaBridgeConfig.load(k -> "  ", k -> "").clientId().equals("jellyfin-bridge"));
        check("group paths normalized to exact segments",
                MediaBridgeConfig.pathSegments("jellyfin-managed").equals(List.of("jellyfin-managed"))
                        && MediaBridgeConfig.pathSegments("/jellyfin-managed").equals(List.of("jellyfin-managed"))
                        && MediaBridgeConfig.pathSegments(" /media/kids/ ").equals(List.of("media", "kids"))
                        && MediaBridgeConfig.pathSegments("/a//b") == null
                        && MediaBridgeConfig.pathSegments("/") == null);
        check("managedGroupPath is the normalized full path", d.managedGroupPath().equals("/jellyfin-managed"));
        check("allowed roles parsed into typed refs",
                MediaBridgeConfig.load(k -> null, Map.of("MEDIA_BRIDGE_ALLOWED_ROLES", "jellyfin-user,app/viewer")::get)
                        .allowedRoleRefs().equals(Set.of(RoleRef.realm("jellyfin-user"), RoleRef.client("app", "viewer"))));
    }

    // ------------------------------------------------------------------ signer

    private static void signerTests() {
        System.out.println("WebhookSigner");
        // RFC 4231 test case 2.
        check("HMAC-SHA256 RFC 4231 vector",
                WebhookSigner.hmacSha256Hex("Jefe", "what do ya want for nothing?")
                        .equals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        // Cross-checked with: printf '%s' '1700000000.{...}' | openssl dgst -sha256 -hmac test-secret
        String body = "{\"deliveryId\":\"d-1\",\"eventType\":\"USER_DELETED\"}";
        check("signature = sha256=hex(HMAC(secret, ts + '.' + body))",
                WebhookSigner.sign("test-secret", 1700000000L, body)
                        .equals("sha256=a0c0167ad91ea2136991c84e9dd27a8e205b02f4f28be604665cdd7704f24a1f"));
        check("empty body still binds the timestamp",
                WebhookSigner.sign("k", 1700000000L, "")
                        .equals("sha256=5c2999a43333a6877f49c8003f235c4f6de40f85b1b7414b70bd470a8db53d97"));
        check("different timestamp -> different signature",
                !WebhookSigner.sign("test-secret", 1700000001L, body)
                        .equals(WebhookSigner.sign("test-secret", 1700000000L, body)));
        check("different secret -> different signature",
                !WebhookSigner.sign("other", 1700000000L, body)
                        .equals(WebhookSigner.sign("test-secret", 1700000000L, body)));
    }

    // ------------------------------------------------------------------ event mapping

    private static void eventTests() {
        System.out.println("WebhookEvents");
        String id = "6f1c2a8e-1111-2222-3333-444455556666";
        expect("USER CREATE", WebhookEvents.classifyAdmin("USER", "CREATE", "users/" + id),
                "USER_CREATED", id, false);
        expect("USER DELETE", WebhookEvents.classifyAdmin("USER", "DELETE", "users/" + id),
                "USER_DELETED", id, false);
        expect("USER UPDATE", WebhookEvents.classifyAdmin("USER", "UPDATE", "users/" + id),
                "USER_UPDATED", id, false);
        expect("USER reset-password ACTION", WebhookEvents.classifyAdmin("USER", "ACTION", "users/" + id + "/reset-password"),
                "USER_PASSWORD_CHANGED", id, false);
        expect("user realm role mapping", WebhookEvents.classifyAdmin("REALM_ROLE_MAPPING", "CREATE",
                "users/" + id + "/role-mappings/realm"), "USER_ROLES_CHANGED", id, false);
        expect("group realm role mapping -> reconcile", WebhookEvents.classifyAdmin("CLIENT_ROLE_MAPPING", "CREATE",
                "groups/abc/role-mappings/clients/xyz"), "STRUCTURE_CHANGED", null, true);
        expect("group membership", WebhookEvents.classifyAdmin("GROUP_MEMBERSHIP", "DELETE",
                "users/" + id + "/groups/g1"), "USER_GROUPS_CHANGED", id, false);
        expect("role composite edit -> reconcile", WebhookEvents.classifyAdmin("REALM_ROLE", "UPDATE",
                "roles-by-id/r1/composites"), "STRUCTURE_CHANGED", null, true);
        expect("REALM update (default roles/groups, settings) -> reconcile",
                WebhookEvents.classifyAdmin("REALM", "UPDATE", ""), "STRUCTURE_CHANGED", null, true);
        expect("CLIENT update -> reconcile",
                WebhookEvents.classifyAdmin("CLIENT", "UPDATE", "clients/x"), "STRUCTURE_CHANGED", null, true);
        expect("CLIENT delete -> reconcile",
                WebhookEvents.classifyAdmin("CLIENT", "DELETE", "clients/x"), "STRUCTURE_CHANGED", null, true);
        check("irrelevant admin resource ignored",
                WebhookEvents.classifyAdmin("AUTH_FLOW", "UPDATE", "authentication/flows/x") == null);
        check("null admin resource type ignored", WebhookEvents.classifyAdmin(null, "UPDATE", "users/" + id) == null);
        expect("Account Console UPDATE_PROFILE", WebhookEvents.classifyUserEvent("UPDATE_PROFILE", id, null),
                "USER_UPDATED", id, false);
        expect("Account Console UPDATE_EMAIL", WebhookEvents.classifyUserEvent("UPDATE_EMAIL", id, null),
                "USER_UPDATED", id, false);
        expect("VERIFY_EMAIL", WebhookEvents.classifyUserEvent("VERIFY_EMAIL", id, null),
                "USER_UPDATED", id, false);
        check("UPDATE_PROFILE without user id ignored", WebhookEvents.classifyUserEvent("UPDATE_PROFILE", null, null) == null);
        expect("self-service DELETE_ACCOUNT", WebhookEvents.classifyUserEvent("DELETE_ACCOUNT", id, null),
                "USER_DELETED", id, false);
        expect("UPDATE_PASSWORD", WebhookEvents.classifyUserEvent("UPDATE_PASSWORD", id, null),
                "USER_PASSWORD_CHANGED", id, false);
        expect("UPDATE_CREDENTIAL password", WebhookEvents.classifyUserEvent("UPDATE_CREDENTIAL", id, "password"),
                "USER_PASSWORD_CHANGED", id, false);
        check("UPDATE_CREDENTIAL otp ignored", WebhookEvents.classifyUserEvent("UPDATE_CREDENTIAL", id, "otp") == null);
        check("LOGIN ignored", WebhookEvents.classifyUserEvent("LOGIN", id, null) == null);

        Map<String, Object> p = WebhookEvents.payload("d-1", "admin",
                new WebhookEvents.Classification("USER_DELETED", id, false),
                "rid", "homelab", "ev-1", "USER_DELETE", "users/" + id, 123L, "admin-cli", "admin-id");
        check("payload field order and contents", List.copyOf(p.keySet()).equals(List.of(
                "deliveryId", "source", "version", "kind", "eventType", "userId", "requiresFullReconcile",
                "realmId", "realm", "sourceEventId", "sourceEventType", "resourcePath", "occurredAt", "actor"))
                && p.get("eventType").equals("USER_DELETED") && p.get("version").equals("1.0.0"));
    }

    private static void expect(String name, WebhookEvents.Classification c, String type, String userId, boolean reconcile) {
        check("event " + name + " -> " + type, c != null && c.eventType().equals(type)
                && java.util.Objects.equals(c.userId(), userId) && c.requiresFullReconcile() == reconcile);
    }

    private static void check(String name, boolean ok) {
        if (ok) {
            passed++;
            System.out.println("  PASS " + name);
        } else {
            failed++;
            System.out.println("  FAIL " + name);
        }
    }

    private TestRunner() {
    }
}
