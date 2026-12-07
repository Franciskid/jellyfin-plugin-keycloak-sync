package fr.fraserv.keycloak.mediabridge;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.authentication.actiontoken.execactions.ExecuteActionsActionToken;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.ModelException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.policy.PasswordPolicyManagerProvider;
import org.keycloak.policy.PolicyError;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.util.JsonSerialization;

import java.lang.reflect.Method;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/**
 * REST surface at {@code /realms/{realm}/media-bridge}. Every endpoint, including
 * {@code /health}, requires a Bearer access token issued in this realm to the
 * configured bridge client ({@code azp == MEDIA_BRIDGE_CLIENT_ID}) for that client's
 * own service account. All mutations re-check {@link MediaBridgePolicy} inside the
 * same Keycloak transaction that performs them.
 *
 * <p>The provider jar ships {@code META-INF/beans.xml} so Keycloak 26 scans it for
 * JAX-RS resources. Do NOT annotate this class with {@code @jakarta.ws.rs.ext.Provider}:
 * on a {@code RealmResourceProvider} sub-resource it makes Quarkus ArC try to
 * CDI-instantiate the class (unsatisfied dependencies on {@link MediaBridgeConfig},
 * {@link MediaBridgePolicy}, {@link WebhookDispatcher}) and Keycloak fails to start.
 * Instances must come from {@link MediaBridgeResourceProviderFactory#create}.
 * Verified live on Keycloak 26.7.2.
 */
public class MediaBridgeResourceProvider implements RealmResourceProvider {

    private static final Logger LOG = Logger.getLogger(MediaBridgeResourceProvider.class);
    private static final int DEFAULT_MAX = 100;
    private static final int MAX_PAGE = 500;
    static final String LISTENER_ID = MediaBridgeEventListenerProviderFactory.PROVIDER_ID;
    static final String SERVICE_ACCOUNT_REASON = "SERVICE_ACCOUNT";
    static final Set<String> ALLOWED_HASH_ALGORITHMS = Set.of("pbkdf2-sha512", "pbkdf2-sha256", "pbkdf2");
    static final int MIN_HASH_ITERATIONS = 1_000;
    static final int MAX_HASH_ITERATIONS = 5_000_000;
    static final int MIN_SALT_BYTES = 8;
    static final int MAX_SALT_BYTES = 128;
    static final int MIN_HASH_BYTES = 16;
    static final int MAX_HASH_BYTES = 128;

    /** Validated PBKDF2 credential payload for new media-only user migration (never logged or echoed). */
    record ParsedPasswordHash(String algorithm, int iterations, byte[] salt, String hashBase64) {
        @Override
        public String toString() {
            return "ParsedPasswordHash[algorithm=" + algorithm + ", iterations=" + iterations + ", redacted]";
        }
    }

    /** How a looked-up user may be exposed through the bridge. */
    enum Visibility {
        /** No such user: 404 {@code User not found}. */
        ABSENT,
        /** The user exists but is a service account: 403 {@code SERVICE_ACCOUNT}, never a 404. */
        SERVICE_ACCOUNT,
        /** A regular user. */
        VISIBLE
    }

    private final KeycloakSession session;
    private final MediaBridgeConfig config;
    private final MediaBridgePolicy policy;
    private final WebhookDispatcher dispatcher;

    private String callerClientId;

    public MediaBridgeResourceProvider(KeycloakSession session, MediaBridgeConfig config,
                                       MediaBridgePolicy policy, WebhookDispatcher dispatcher) {
        this.session = session;
        this.config = config;
        this.policy = policy;
        this.dispatcher = dispatcher;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {
    }

    // ------------------------------------------------------------------ endpoints

    @GET
    @Path("health")
    @Produces(MediaType.APPLICATION_JSON)
    public Response health() {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        return json(Response.Status.OK, healthBody(realm, config,
                findGroup(realm, config.managedGroup()) != null, dispatcher != null, listenerEnabled(realm)));
    }

    /** The {@code GET /health} document; {@code realmId} lets the bridge pin the immutable realm id. */
    static Map<String, Object> healthBody(RealmModel realm, MediaBridgeConfig config, boolean managedGroupExists,
                                          boolean webhookConfigured, boolean listenerEnabled) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "ok");
        body.put("version", MediaBridgeResourceProviderFactory.VERSION);
        body.put("realm", realm.getName());
        body.put("realmId", realm.getId());
        body.put("clientId", config.clientId());
        body.put("managedGroup", config.managedGroup());
        body.put("managedGroupExists", managedGroupExists);
        body.put("allowedRoles", List.copyOf(config.allowedRoles()));
        body.put("allowedGroups", List.copyOf(config.allowedGroups()));
        body.put("webhookConfigured", webhookConfigured);
        body.put("listenerEnabled", listenerEnabled);
        body.put("adminEventsEnabled", realm.isAdminEventsEnabled());
        body.put("capabilities", List.of("media-roles", "password-hash-import"));
        return body;
    }

    @GET
    @Path("users")
    @Produces(MediaType.APPLICATION_JSON)
    public Response listUsers(@QueryParam("first") Integer first,
                              @QueryParam("max") Integer max,
                              @QueryParam("sub") String sub,
                              @QueryParam("username") String username,
                              @QueryParam("email") String email) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        int firstResult = first == null || first < 0 ? 0 : first;
        int maxResults = max == null || max <= 0 ? DEFAULT_MAX : Math.min(max, MAX_PAGE);

        List<Map<String, Object>> users = new ArrayList<>();
        boolean lookup = notBlank(sub) || notBlank(username) || notBlank(email);
        int rawCount;
        if (lookup) {
            UserModel user = notBlank(sub) ? session.users().getUserById(realm, sub.trim())
                    : notBlank(username) ? session.users().getUserByUsername(realm, username.trim())
                    : session.users().getUserByEmail(realm, email.trim());
            Visibility visibility = classify(user);
            if (notBlank(sub) && visibility == Visibility.SERVICE_ACCOUNT) {
                // An exact sub lookup must never make a service account look deleted.
                return serviceAccountRefused();
            }
            if (visibility == Visibility.VISIBLE) {
                users.add(represent(realm, user));
            }
            rawCount = users.size();
        } else {
            GroupModel group = findGroup(realm, config.managedGroup());
            if (group == null) {
                return error(Response.Status.PRECONDITION_FAILED,
                        "Managed group '" + config.managedGroup() + "' does not exist in realm", null);
            }
            // Count the raw slice before filtering, so a slice made only of service accounts
            // (count == 0) still tells the caller that more members may follow.
            List<UserModel> slice = session.users().getGroupMembersStream(realm, group, firstResult, maxResults)
                    .collect(Collectors.toList());
            rawCount = slice.size();
            slice.stream().filter(this::visible).forEach(u -> users.add(represent(realm, u)));
        }

        return json(Response.Status.OK, pageEnvelope(lookup ? 0 : firstResult, lookup ? 1 : maxResults,
                rawCount, !lookup && rawCount >= maxResults, users));
    }

    /**
     * The {@code GET /users} envelope: {@code count} is the users returned, {@code rawCount} the raw
     * members read for this slice before service accounts were filtered out, and {@code hasMore}
     * whether paging must continue (a full raw slice), even when {@code count} is 0.
     */
    static Map<String, Object> pageEnvelope(int first, int max, int rawCount, boolean hasMore,
                                            List<Map<String, Object>> users) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("first", first);
        body.put("max", max);
        body.put("count", users.size());
        body.put("rawCount", rawCount);
        body.put("hasMore", hasMore);
        body.put("users", users);
        return body;
    }

    @GET
    @Path("users/{sub}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getUser(@PathParam("sub") String sub) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        UserModel user = session.users().getUserById(realm, sub);
        Response hidden = lookupRefusal(user);
        if (hidden != null) {
            return hidden;
        }
        return json(Response.Status.OK, represent(realm, user));
    }

    @POST
    @Path("users")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response createUser(String rawBody) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        Map<String, Object> req = parse(rawBody);
        if (req == null) {
            return error(Response.Status.BAD_REQUEST, "Request body must be a JSON object", null);
        }

        String username = trimToNull(string(req, "username"));
        String email = trimToNull(string(req, "email"));
        String password = string(req, "password");
        Object rawPasswordHash = req.get("passwordHash");
        boolean sendEmail = bool(req, "sendUpdatePasswordEmail", false);
        List<String> requestedRoles;
        try {
            requestedRoles = stringList(req, "roles");
        } catch (IllegalArgumentException e) {
            return error(Response.Status.BAD_REQUEST, e.getMessage(), null);
        }

        if (username == null || username.length() > 255 || username.chars().anyMatch(Character::isWhitespace)) {
            return error(Response.Status.BAD_REQUEST, "username is required, max 255 chars, no whitespace", null);
        }
        if (email != null && (!email.contains("@") || email.length() > 255)) {
            return error(Response.Status.BAD_REQUEST, "email is not valid", null);
        }
        if (password != null && password.isBlank()) {
            return error(Response.Status.BAD_REQUEST, "password must not be blank", null);
        }
        int passwordModes = (password != null ? 1 : 0) + (rawPasswordHash != null ? 1 : 0) + (sendEmail ? 1 : 0);
        if (passwordModes > 1) {
            return error(Response.Status.BAD_REQUEST,
                    "password, passwordHash and sendUpdatePasswordEmail are mutually exclusive", null);
        }
        if (sendEmail && email == null) {
            return error(Response.Status.BAD_REQUEST, "sendUpdatePasswordEmail requires an email", null);
        }

        ParsedPasswordHash parsedHash = null;
        if (rawPasswordHash != null) {
            try {
                parsedHash = parsePasswordHash(rawPasswordHash);
            } catch (IllegalArgumentException e) {
                return error(Response.Status.BAD_REQUEST, e.getMessage(), null);
            }
        }

        // Typed check: a client role never satisfies a realm-role allowlist entry (or vice
        // versa), and privileged roles are refused even if someone allowlisted them.
        List<String> disallowed = requestedRoles.stream()
                .filter(r -> !policy.isAllowedRole(RoleRef.parse(r), realm))
                .toList();
        if (!disallowed.isEmpty()) {
            audit("CREATE", username, "refused", List.of("ROLE_NOT_ALLOWED:" + disallowed));
            Map<String, Object> extra = new LinkedHashMap<>();
            extra.put("disallowedRoles", disallowed);
            extra.put("allowedRoles", List.copyOf(config.allowedRoles()));
            return error(Response.Status.FORBIDDEN, "Requested roles are not in the media allowlist", extra);
        }
        List<RoleModel> roles = new ArrayList<>();
        List<String> missingRoles = new ArrayList<>();
        for (String name : new LinkedHashSet<>(requestedRoles)) {
            RoleModel role = resolveRole(realm, RoleRef.parse(name));
            if (role == null) {
                missingRoles.add(name);
            } else {
                roles.add(role);
            }
        }
        if (!missingRoles.isEmpty()) {
            return error(Response.Status.BAD_REQUEST, "Requested roles do not exist in realm",
                    Map.of("missingRoles", missingRoles));
        }

        GroupModel managed = findGroup(realm, config.managedGroup());
        if (managed == null) {
            return error(Response.Status.PRECONDITION_FAILED,
                    "Managed group '" + config.managedGroup() + "' does not exist in realm", null);
        }

        if (session.users().getUserByUsername(realm, username) != null) {
            return error(Response.Status.CONFLICT, "Username already exists", Map.of("field", "username"));
        }
        if (email != null && !realm.isDuplicateEmailsAllowed()
                && session.users().getUserByEmail(realm, email) != null) {
            return error(Response.Status.CONFLICT, "Email already exists", Map.of("field", "email"));
        }

        UserModel user = session.users().addUser(realm, username);
        user.setEnabled(true);
        if (email != null) {
            user.setEmail(email);
            user.setEmailVerified(bool(req, "emailVerified", false));
        }
        String firstName = trimToNull(string(req, "firstName"));
        String lastName = trimToNull(string(req, "lastName"));
        if (firstName != null) {
            user.setFirstName(firstName);
        }
        if (lastName != null) {
            user.setLastName(lastName);
        }
        user.joinGroup(managed);
        roles.forEach(user::grantRole);

        // Realm default groups/roles are applied by addUser; refuse to create anything
        // the bridge would not be allowed to manage afterwards.
        MediaBridgePolicy.Audit createdAudit = policy.audit(realm, user);
        if (!createdAudit.result().eligible()) {
            session.getTransactionManager().setRollbackOnly();
            audit("CREATE", username, "refused", createdAudit.result().reasons());
            return error(Response.Status.FORBIDDEN,
                    "Created user would not satisfy the media-only policy (check realm default groups/roles)",
                    Map.of("refusalReasons", createdAudit.result().reasons()));
        }

        String passwordSetup = "none";
        if (password != null) {
            Response invalid = applyPassword(realm, user, password);
            if (invalid != null) {
                session.getTransactionManager().setRollbackOnly();
                return invalid;
            }
            passwordSetup = "password_set";
        } else if (parsedHash != null) {
            Response invalid = applyPasswordHash(user, parsedHash);
            if (invalid != null) {
                session.getTransactionManager().setRollbackOnly();
                return invalid;
            }
            passwordSetup = "hash_imported";
        } else if (sendEmail) {
            user.addRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
            passwordSetup = queueUpdatePasswordEmail(realm, user) ? "email_queued" : "email_failed";
        }

        audit("CREATE", user.getId() + " (" + username + ")", "ok", List.of());
        notifyBridge(realm, WebhookEvents.USER_CREATED, user.getId());

        Map<String, Object> body = represent(realm, user);
        body.put("passwordSetup", passwordSetup);
        URI location = session.getContext().getUri().getAbsolutePathBuilder().path(user.getId()).build();
        return Response.created(location).entity(body).type(MediaType.APPLICATION_JSON_TYPE).build();
    }

    @PUT
    @Path("users/{sub}/password")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response setPassword(@PathParam("sub") String sub, String rawBody) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        Map<String, Object> req = parse(rawBody);
        if (req == null) {
            return error(Response.Status.BAD_REQUEST, "Request body must be a JSON object", null);
        }
        String password = string(req, "password");
        if (password == null) {
            password = string(req, "newPassword");
        }
        if (password == null || password.isBlank()) {
            return error(Response.Status.BAD_REQUEST, "password must not be blank", null);
        }

        UserModel user = session.users().getUserById(realm, sub);
        Response hidden = lookupRefusal(user);
        if (hidden != null) {
            return hidden;
        }
        EligibilityResult result = policy.evaluate(realm, user);
        if (!result.eligible()) {
            audit("SET_PASSWORD", sub, "refused", result.reasons());
            return refused(result);
        }
        Response invalid = applyPassword(realm, user, password);
        if (invalid != null) {
            return invalid;
        }
        audit("SET_PASSWORD", sub, "ok", List.of());
        notifyBridge(realm, WebhookEvents.USER_PASSWORD_CHANGED, user.getId());
        return Response.noContent().build();
    }

    /**
     * Grants or revokes ONLY explicitly allowlisted media roles (e.g. {@code jellyfin-user},
     * {@code seerr-user}) on any non-service-account user. Never touches non-media roles,
     * groups, passwords, or service accounts, so multi-app accounts stay protected while
     * still letting Jellyfin grant media access directly.
     */
    @POST
    @Path("users/{sub}/media-roles")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response updateMediaRoles(@PathParam("sub") String sub, String rawBody) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        Map<String, Object> req = parse(rawBody);
        if (req == null) {
            return error(Response.Status.BAD_REQUEST, "Request body must be a JSON object", null);
        }

        List<String> grantNames;
        List<String> revokeNames;
        try {
            grantNames = stringList(req, "grant");
            revokeNames = stringList(req, "revoke");
        } catch (IllegalArgumentException e) {
            return error(Response.Status.BAD_REQUEST, e.getMessage(), null);
        }
        if (grantNames.isEmpty() && revokeNames.isEmpty()) {
            return error(Response.Status.BAD_REQUEST, "At least one role in grant or revoke is required", null);
        }

        List<String> allRequested = new ArrayList<>(grantNames.size() + revokeNames.size());
        allRequested.addAll(grantNames);
        allRequested.addAll(revokeNames);
        List<String> disallowed = allRequested.stream()
                .filter(r -> !policy.isAllowedRole(RoleRef.parse(r), realm))
                .distinct()
                .toList();
        if (!disallowed.isEmpty()) {
            audit("MEDIA_ROLES", sub, "refused", List.of("ROLE_NOT_ALLOWED:" + disallowed));
            Map<String, Object> extra = new LinkedHashMap<>();
            extra.put("disallowedRoles", disallowed);
            extra.put("allowedRoles", List.copyOf(config.allowedRoles()));
            return error(Response.Status.FORBIDDEN, "Requested roles are not in the media allowlist", extra);
        }

        UserModel user = session.users().getUserById(realm, sub);
        Response hidden = lookupRefusal(user);
        if (hidden != null) {
            return hidden;
        }

        List<RoleModel> grantRoles = new ArrayList<>();
        List<RoleModel> revokeRoles = new ArrayList<>();
        List<String> missingRoles = new ArrayList<>();
        for (String name : new LinkedHashSet<>(grantNames)) {
            RoleModel role = resolveRole(realm, RoleRef.parse(name));
            if (role == null) {
                missingRoles.add(name);
            } else {
                grantRoles.add(role);
            }
        }
        for (String name : new LinkedHashSet<>(revokeNames)) {
            RoleModel role = resolveRole(realm, RoleRef.parse(name));
            if (role == null) {
                missingRoles.add(name);
            } else {
                revokeRoles.add(role);
            }
        }
        if (!missingRoles.isEmpty()) {
            return error(Response.Status.BAD_REQUEST, "Requested roles do not exist in realm",
                    Map.of("missingRoles", missingRoles));
        }

        grantRoles.forEach(user::grantRole);
        revokeRoles.forEach(user::deleteRoleMapping);

        audit("MEDIA_ROLES", sub + " grant=" + grantNames + " revoke=" + revokeNames, "ok", List.of());
        notifyBridge(realm, WebhookEvents.USER_ROLES_CHANGED, user.getId());
        return json(Response.Status.OK, represent(realm, user));
    }

    @DELETE
    @Path("users/{sub}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response deleteUser(@PathParam("sub") String sub) {
        Response denied = authenticate();
        if (denied != null) {
            return denied;
        }
        RealmModel realm = realm();
        UserModel user = session.users().getUserById(realm, sub);
        Response hidden = lookupRefusal(user);
        if (hidden != null) {
            return hidden;
        }
        EligibilityResult result = policy.evaluate(realm, user);
        if (!result.eligible()) {
            audit("DELETE", sub, "refused", result.reasons());
            return refused(result);
        }
        String userId = user.getId();
        session.sessions().removeUserSessions(realm, user);
        if (!new UserManager(session).removeUser(realm, user)) {
            session.getTransactionManager().setRollbackOnly();
            audit("DELETE", sub, "failed", List.of("REMOVE_USER_FAILED"));
            return error(Response.Status.INTERNAL_SERVER_ERROR, "User could not be removed", null);
        }
        audit("DELETE", sub, "ok", List.of());
        notifyBridge(realm, WebhookEvents.USER_DELETED, userId);
        return Response.noContent().build();
    }

    // ------------------------------------------------------------------ auth

    /** @return null when the caller is the bridge client's service account, else the error response */
    private Response authenticate() {
        RealmModel realm = realm();
        if (realm == null) {
            return error(Response.Status.NOT_FOUND, "Realm not found", null);
        }
        Object authResult;
        try {
            authResult = new AppAuthManager.BearerTokenAuthenticator(session).authenticate();
        } catch (RuntimeException e) {
            LOG.debugf("media-bridge: bearer authentication failed: %s", e.toString());
            authResult = null;
        }
        if (authResult == null) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"" + realm.getName() + "\"")
                    .entity(Map.of("error", "unauthorized"))
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .build();
        }

        AccessToken token = authAccessor(authResult, "token", AccessToken.class);
        UserModel caller = authAccessor(authResult, "user", UserModel.class);
        String azp = token == null ? null : token.getIssuedFor();
        if (azp == null || !azp.equals(config.clientId())) {
            LOG.warnf("media-bridge: rejected token issued for '%s' (expected '%s')", azp, config.clientId());
            return error(Response.Status.FORBIDDEN, "Token was not issued to the media bridge client", null);
        }
        ClientModel client = realm.getClientByClientId(config.clientId());
        if (client == null || !client.isEnabled() || !client.isServiceAccountsEnabled()) {
            return error(Response.Status.FORBIDDEN, "Media bridge client is missing, disabled or has no service account", null);
        }
        if (caller == null || !client.getId().equals(caller.getServiceAccountClientLink())) {
            LOG.warnf("media-bridge: rejected token for client '%s' not belonging to its service account", azp);
            return error(Response.Status.FORBIDDEN, "Token must belong to the media bridge service account", null);
        }
        callerClientId = azp;
        return null;
    }

    /**
     * AuthenticationManager.AuthResult has been both a class with getters and a
     * record across Keycloak versions; read it reflectively so this provider is not
     * tied to one shape.
     */
    private static <T> T authAccessor(Object authResult, String name, Class<T> type) {
        String getter = "get" + Character.toUpperCase(name.charAt(0)) + name.substring(1);
        for (String candidate : new String[]{name, getter}) {
            try {
                Method m = authResult.getClass().getMethod(candidate);
                Object value = m.invoke(authResult);
                if (type.isInstance(value)) {
                    return type.cast(value);
                }
            } catch (ReflectiveOperationException | RuntimeException ignored) {
                // try next shape
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ helpers

    private RealmModel realm() {
        return session.getContext().getRealm();
    }

    /** Service accounts are never exposed through the bridge. */
    private boolean visible(UserModel user) {
        return classify(user) == Visibility.VISIBLE;
    }

    static Visibility classify(UserModel user) {
        if (user == null) {
            return Visibility.ABSENT;
        }
        return user.getServiceAccountClientLink() != null ? Visibility.SERVICE_ACCOUNT : Visibility.VISIBLE;
    }

    /** @return null when the user may be exposed, else 404 (absent) or 403 SERVICE_ACCOUNT */
    private static Response lookupRefusal(UserModel user) {
        return switch (classify(user)) {
            case ABSENT -> userNotFound();
            case SERVICE_ACCOUNT -> serviceAccountRefused();
            case VISIBLE -> null;
        };
    }

    private Map<String, Object> represent(RealmModel realm, UserModel user) {
        MediaBridgePolicy.Audit a = policy.audit(realm, user);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sub", user.getId());
        m.put("username", user.getUsername());
        m.put("email", user.getEmail());
        m.put("firstName", user.getFirstName());
        m.put("lastName", user.getLastName());
        m.put("enabled", user.isEnabled());
        m.put("emailVerified", user.isEmailVerified());
        m.put("createdTimestamp", user.getCreatedTimestamp());
        m.put("federated", user.getFederationLink() != null);
        m.put("requiredActions", user.getRequiredActionsStream().collect(Collectors.toList()));
        m.put("inManagedGroup", a.inManagedGroup());
        m.put("groups", a.groups());
        m.put("effectiveRealmRoles", a.effectiveRealmRoles());
        m.put("effectiveClientRoles", a.effectiveClientRoles());
        m.put("eligibleForJellyfinMutation", a.result().eligible());
        m.put("refusalReasons", a.result().reasons());
        return m;
    }

    /** Validates the realm password policy, then sets a non-temporary password. */
    private Response applyPassword(RealmModel realm, UserModel user, String password) {
        PasswordPolicyManagerProvider policyManager = session.getProvider(PasswordPolicyManagerProvider.class);
        if (policyManager != null) {
            PolicyError policyError = policyManager.validate(realm, user, password);
            if (policyError != null) {
                Map<String, Object> extra = new LinkedHashMap<>();
                extra.put("policyError", policyError.getMessage());
                Object[] params = policyError.getParameters();
                List<String> paramList = params == null ? List.of()
                        : java.util.Arrays.stream(params).map(java.util.Objects::toString).toList();
                extra.put("policyParameters", paramList);
                return error(Response.Status.BAD_REQUEST, "Password does not satisfy the realm password policy", extra);
            }
        }
        boolean updated;
        try {
            updated = user.credentialManager().updateCredential(UserCredentialModel.password(password, false));
        } catch (ModelException e) {
            session.getTransactionManager().setRollbackOnly();
            return error(Response.Status.BAD_REQUEST, "Password was rejected by Keycloak",
                    Map.of("policyError", String.valueOf(e.getMessage())));
        }
        if (!updated) {
            // No credential provider accepted the update: keep UPDATE_PASSWORD and roll back.
            session.getTransactionManager().setRollbackOnly();
            LOG.warnf("media-bridge: password credential update returned false for user %s", user.getId());
            return error(Response.Status.INTERNAL_SERVER_ERROR, "Password could not be updated",
                    Map.of("reason", "CREDENTIAL_UPDATE_FAILED"));
        }
        user.removeRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
        return null;
    }

    /**
     * Parses and validates an imported PBKDF2 password hash (Jellyfin migration). Strict algorithm
     * allowlist and iteration/length bounds; never includes raw salt or hash values in error messages.
     */
    static ParsedPasswordHash parsePasswordHash(Object raw) {
        if (!(raw instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("passwordHash must be a JSON object");
        }
        Object algObj = map.get("algorithm");
        if (!(algObj instanceof String algStr) || algStr.isBlank()) {
            throw new IllegalArgumentException("passwordHash.algorithm is required");
        }
        String algorithm = algStr.trim().toLowerCase(Locale.ROOT);
        if (!ALLOWED_HASH_ALGORITHMS.contains(algorithm)) {
            throw new IllegalArgumentException("passwordHash.algorithm must be one of " + ALLOWED_HASH_ALGORITHMS);
        }

        Object iterObj = map.get("iterations");
        int iterations;
        if (iterObj instanceof Integer i) {
            iterations = i;
        } else if (iterObj instanceof Long l && l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) {
            iterations = l.intValue();
        } else if (iterObj instanceof Number n && n.doubleValue() == Math.floor(n.doubleValue())
                && n.longValue() >= Integer.MIN_VALUE && n.longValue() <= Integer.MAX_VALUE) {
            iterations = n.intValue();
        } else {
            throw new IllegalArgumentException("passwordHash.iterations must be an integer");
        }
        if (iterations < MIN_HASH_ITERATIONS || iterations > MAX_HASH_ITERATIONS) {
            throw new IllegalArgumentException("passwordHash.iterations must be between "
                    + MIN_HASH_ITERATIONS + " and " + MAX_HASH_ITERATIONS);
        }

        byte[] salt = decodeStrictBase64(map.get("salt"), "passwordHash.salt", MIN_SALT_BYTES, MAX_SALT_BYTES);
        byte[] hash = decodeStrictBase64(map.get("hash"), "passwordHash.hash", MIN_HASH_BYTES, MAX_HASH_BYTES);
        return new ParsedPasswordHash(algorithm, iterations, salt, Base64.getEncoder().encodeToString(hash));
    }

    private static byte[] decodeStrictBase64(Object raw, String field, int minBytes, int maxBytes) {
        if (!(raw instanceof String s) || s.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(s.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(field + " must be valid base64");
        }
        if (decoded.length < minBytes || decoded.length > maxBytes) {
            throw new IllegalArgumentException(field + " must decode to " + minBytes + "-" + maxBytes + " bytes");
        }
        return decoded;
    }

    private Response applyPasswordHash(UserModel user, ParsedPasswordHash hash) {
        try {
            PasswordCredentialModel credential = PasswordCredentialModel.createFromValues(
                    hash.algorithm(), hash.salt(), hash.iterations(), hash.hashBase64());
            if (user.credentialManager().createStoredCredential(credential) == null) {
                session.getTransactionManager().setRollbackOnly();
                LOG.warnf("media-bridge: password hash import returned null for user %s", user.getId());
                return error(Response.Status.INTERNAL_SERVER_ERROR, "Password hash could not be imported",
                        Map.of("reason", "CREDENTIAL_IMPORT_FAILED"));
            }
        } catch (RuntimeException e) {
            session.getTransactionManager().setRollbackOnly();
            LOG.warnf("media-bridge: password hash import failed for user %s", user.getId());
            return error(Response.Status.INTERNAL_SERVER_ERROR, "Password hash could not be imported",
                    Map.of("reason", "CREDENTIAL_IMPORT_FAILED"));
        } finally {
            Arrays.fill(hash.salt(), (byte) 0);
        }
        user.removeRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
        return null;
    }

    /**
     * Builds the execute-actions link inside the current transaction, then sends the
     * email only after the transaction commits, so a rolled-back creation never emits a
     * dangling email. Delivery failures after commit are logged (the user keeps the
     * UPDATE_PASSWORD required action and an admin can resend).
     *
     * @return false when the link could not be prepared (nothing is queued)
     */
    private boolean queueUpdatePasswordEmail(RealmModel realm, UserModel user) {
        int lifespan = realm.getActionTokenGeneratedByAdminLifespan();
        List<String> actions = List.of(UserModel.RequiredAction.UPDATE_PASSWORD.name());
        String builtLink;
        try {
            ExecuteActionsActionToken token = new ExecuteActionsActionToken(
                    user.getId(), user.getEmail(), Math.toIntExact(Time.currentTimeSeconds() + lifespan), actions,
                    null, Constants.ACCOUNT_MANAGEMENT_CLIENT_ID);
            KeycloakUriInfo uri = session.getContext().getUri();
            UriBuilder builder = LoginActionsService.actionTokenProcessor(uri);
            builder.queryParam("key", token.serialize(session, realm, uri));
            builtLink = builder.build(realm.getName()).toString();
        } catch (RuntimeException e) {
            LOG.warnf("media-bridge: could not prepare UPDATE_PASSWORD email for user %s: %s", user.getId(), e.toString());
            return false;
        }
        String link = builtLink;
        String userId = user.getId();
        long lifespanMinutes = TimeUnit.SECONDS.toMinutes(lifespan);
        AfterCommit.run(session, () -> {
            try {
                session.getProvider(EmailTemplateProvider.class)
                        .setAttribute(Constants.TEMPLATE_ATTR_REQUIRED_ACTIONS, actions)
                        .setRealm(realm)
                        .setUser(user)
                        .sendExecuteActions(link, lifespanMinutes);
                LOG.debugf("media-bridge: sent UPDATE_PASSWORD email to user %s", userId);
            } catch (EmailException | RuntimeException e) {
                LOG.warnf("media-bridge: could not send UPDATE_PASSWORD email to user %s: %s", userId, e.toString());
            }
        });
        return true;
    }

    private void notifyBridge(RealmModel realm, String eventType, String userId) {
        if (dispatcher == null) {
            return;
        }
        WebhookEvents.Classification c = new WebhookEvents.Classification(eventType, userId, false);
        Map<String, Object> payload = WebhookEvents.payload(
                UUID.randomUUID().toString(), WebhookEvents.KIND_BRIDGE, c,
                realm.getId(), realm.getName(), null, "MEDIA_BRIDGE_" + eventType,
                "users/" + userId, System.currentTimeMillis(), callerClientId, null);
        AfterCommit.run(session, () -> dispatcher.dispatch(payload));
    }

    private void audit(String action, String target, String outcome, List<String> reasons) {
        LOG.infof("media-bridge audit: realm=%s caller=%s action=%s target=%s outcome=%s reasons=%s",
                realm() == null ? null : realm().getName(), callerClientId, action, target, outcome, reasons);
    }

    /** Exact full-path lookup: a bare name means the top-level group of that name. */
    static GroupModel findGroup(RealmModel realm, String nameOrPath) {
        List<String> wanted = MediaBridgeConfig.pathSegments(nameOrPath);
        if (realm == null || wanted == null) {
            return null;
        }
        String leaf = wanted.get(wanted.size() - 1);
        return realm.getGroupsStream()
                .filter(g -> leaf.equals(g.getName()))
                .filter(g -> {
                    try {
                        return wanted.equals(MediaBridgePolicy.groupSegments(g));
                    } catch (MediaBridgePolicy.TraversalException e) {
                        return false;
                    }
                })
                .findFirst()
                .orElse(null);
    }

    private static boolean listenerEnabled(RealmModel realm) {
        try {
            return realm.getEventsListenersStream().anyMatch(LISTENER_ID::equals);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static RoleModel resolveRole(RealmModel realm, RoleRef ref) {
        if (ref == null) {
            return null;
        }
        if (ref.isClientRole()) {
            ClientModel client = realm.getClientByClientId(ref.clientId());
            return client == null ? null : client.getRole(ref.name());
        }
        return realm.getRole(ref.name());
    }

    private Response refused(EligibilityResult result) {
        return error(Response.Status.FORBIDDEN, "User is not eligible for media-bridge mutation",
                Map.of("refusalReasons", result.reasons()));
    }

    private static Response userNotFound() {
        return error(Response.Status.NOT_FOUND, "User not found", null);
    }

    /** 403, never 404: the bridge must not mistake a service account for a deleted user. */
    private static Response serviceAccountRefused() {
        return json(Response.Status.FORBIDDEN, serviceAccountErrorBody());
    }

    static Map<String, Object> serviceAccountErrorBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "Protected service account");
        body.put("reason", SERVICE_ACCOUNT_REASON);
        return body;
    }

    private static Response error(Response.Status status, String message, Map<String, ?> extra) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", message);
        if (extra != null) {
            body.putAll(extra);
        }
        return json(status, body);
    }

    private static Response json(Response.Status status, Object body) {
        return Response.status(status).entity(body).type(MediaType.APPLICATION_JSON_TYPE).build();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            Object parsed = JsonSerialization.readValue(raw, Object.class);
            return parsed instanceof Map<?, ?> map ? (Map<String, Object>) map : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static String string(Map<String, Object> req, String key) {
        Object v = req.get(key);
        return v instanceof String s ? s : null;
    }

    private static boolean bool(Map<String, Object> req, String key, boolean def) {
        Object v = req.get(key);
        return v instanceof Boolean b ? b : def;
    }

    private static List<String> stringList(Map<String, Object> req, String key) {
        Object v = req.get(key);
        if (v == null) {
            return List.of();
        }
        if (!(v instanceof Collection<?> c)) {
            throw new IllegalArgumentException(key + " must be an array of strings");
        }
        List<String> out = new ArrayList<>();
        for (Object o : c) {
            if (!(o instanceof String s) || s.isBlank()) {
                throw new IllegalArgumentException(key + " must be an array of non-blank strings");
            }
            out.add(s.trim());
        }
        return out;
    }

    private static String trimToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
