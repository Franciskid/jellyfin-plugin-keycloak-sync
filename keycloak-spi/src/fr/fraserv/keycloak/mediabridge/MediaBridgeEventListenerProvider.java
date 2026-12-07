package fr.fraserv.keycloak.mediabridge;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.AuthDetails;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.util.Map;
import java.util.UUID;

/**
 * Turns relevant admin events (users, role mappings, group membership, group, role,
 * realm and client structure) and user events (self-service DELETE_ACCOUNT, password
 * updates, Account Console profile/email updates) into signed webhooks. Delivery is queued after the transaction commits and runs
 * on the dispatcher's own thread.
 */
public class MediaBridgeEventListenerProvider implements EventListenerProvider {

    private final KeycloakSession session;
    private final WebhookDispatcher dispatcher;

    MediaBridgeEventListenerProvider(KeycloakSession session, WebhookDispatcher dispatcher) {
        this.session = session;
        this.dispatcher = dispatcher;
    }

    @Override
    public void onEvent(Event event) {
        if (dispatcher == null || event == null || event.getType() == null) {
            return;
        }
        Map<String, String> details = event.getDetails();
        String credentialType = details == null ? null : details.get("credential_type");
        WebhookEvents.Classification c =
                WebhookEvents.classifyUserEvent(event.getType().name(), event.getUserId(), credentialType);
        if (c == null) {
            return;
        }
        Map<String, Object> payload = WebhookEvents.payload(
                UUID.randomUUID().toString(), WebhookEvents.KIND_USER, c,
                event.getRealmId(), realmName(event.getRealmId()),
                event.getId(), event.getType().name(), null, event.getTime(),
                event.getClientId(), event.getUserId());
        AfterCommit.run(session, () -> dispatcher.dispatch(payload));
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        if (dispatcher == null || event == null || event.getResourceType() == null) {
            return;
        }
        String operation = event.getOperationType() == null ? null : event.getOperationType().name();
        WebhookEvents.Classification c = WebhookEvents.classifyAdmin(
                event.getResourceType().name(), operation, event.getResourcePath());
        if (c == null) {
            return;
        }
        AuthDetails auth = event.getAuthDetails();
        Map<String, Object> payload = WebhookEvents.payload(
                UUID.randomUUID().toString(), WebhookEvents.KIND_ADMIN, c,
                event.getRealmId(), realmName(event.getRealmId()),
                event.getId(), event.getResourceType().name() + (operation == null ? "" : "_" + operation),
                event.getResourcePath(), event.getTime(),
                auth == null ? null : auth.getClientId(),
                auth == null ? null : auth.getUserId());
        AfterCommit.run(session, () -> dispatcher.dispatch(payload));
    }

    private String realmName(String realmId) {
        if (realmId == null) {
            return null;
        }
        try {
            RealmModel current = session.getContext().getRealm();
            if (current != null && realmId.equals(current.getId())) {
                return current.getName();
            }
            RealmModel realm = session.realms().getRealm(realmId);
            return realm == null ? null : realm.getName();
        } catch (RuntimeException e) {
            return null;
        }
    }

    @Override
    public void close() {
    }
}
