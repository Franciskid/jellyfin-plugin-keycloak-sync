package fr.fraserv.keycloak.mediabridge;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/**
 * Mounts the bridge at {@code /realms/{realm}/media-bridge}.
 */
public class MediaBridgeResourceProviderFactory implements RealmResourceProviderFactory {

    public static final String PROVIDER_ID = "media-bridge";
    public static final String VERSION = "1.0.0";
    private static final Logger LOG = Logger.getLogger(MediaBridgeResourceProviderFactory.class);

    private MediaBridgeConfig config;
    private MediaBridgePolicy policy;
    private WebhookDispatcher dispatcher;

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new MediaBridgeResourceProvider(session, config, policy, dispatcher);
    }

    @Override
    public void init(Config.Scope scope) {
        config = MediaBridgeConfig.load(scope);
        policy = new MediaBridgePolicy(config);
        dispatcher = WebhookDispatcher.create(config);
        LOG.infof("media-bridge %s initialised: %s", VERSION, config);
        for (String r : config.allowedRoles()) {
            RoleRef ref = RoleRef.parse(r);
            if (ref == null) {
                LOG.warnf("media-bridge: ignoring malformed allowed role '%s'", r);
            } else if (MediaBridgePolicy.isPrivileged(ref, null)) {
                LOG.warnf("media-bridge: allowed role '%s' is privileged and will never be accepted", r);
            }
        }
        if (config.managedGroupSegments() == null) {
            LOG.warnf("media-bridge: managed group '%s' is not a valid group path; no user will be eligible",
                    config.managedGroup());
        }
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
