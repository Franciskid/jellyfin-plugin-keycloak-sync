package fr.fraserv.keycloak.mediabridge;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Event listener {@code media-bridge-events}. Enable it per realm under
 * Realm settings → Events → Event listeners. Webhooks are sent only when
 * {@code MEDIA_BRIDGE_WEBHOOK_URL} and {@code MEDIA_BRIDGE_WEBHOOK_SECRET} are set.
 */
public class MediaBridgeEventListenerProviderFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "media-bridge-events";
    private static final Logger LOG = Logger.getLogger(MediaBridgeEventListenerProviderFactory.class);

    private WebhookDispatcher dispatcher;

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new MediaBridgeEventListenerProvider(session, dispatcher);
    }

    @Override
    public void init(Config.Scope scope) {
        MediaBridgeConfig config = MediaBridgeConfig.load(scope);
        dispatcher = WebhookDispatcher.create(config);
        LOG.infof("media-bridge-events initialised (webhooks %s)", dispatcher == null ? "disabled" : "enabled");
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
        if (dispatcher != null) {
            dispatcher.close();
            dispatcher = null;
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
