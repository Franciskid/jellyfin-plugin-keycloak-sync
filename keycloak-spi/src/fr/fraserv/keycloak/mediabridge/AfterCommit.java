package fr.fraserv.keycloak.mediabridge;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;

/**
 * Runs an action only once the surrounding Keycloak transaction has committed,
 * so webhooks never announce a change that was rolled back. Runs immediately
 * when no transaction is active. A failing action is logged and never propagates:
 * the transaction it follows has already committed.
 */
final class AfterCommit implements KeycloakTransaction {

    private static final Logger LOG = Logger.getLogger(AfterCommit.class);

    private final Runnable action;
    private boolean active;
    private boolean rollbackOnly;

    private AfterCommit(Runnable action) {
        this.action = action;
    }

    static void run(KeycloakSession session, Runnable action) {
        KeycloakTransactionManager tm = session == null ? null : session.getTransactionManager();
        if (tm == null || !tm.isActive()) {
            runSafely(action);
            return;
        }
        tm.enlistAfterCompletion(new AfterCommit(action));
    }

    @Override
    public void begin() {
        active = true;
    }

    @Override
    public void commit() {
        active = false;
        if (!rollbackOnly) {
            runSafely(action);
        }
    }

    private static void runSafely(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException e) {
            LOG.warnf("media-bridge: post-commit action failed: %s", e.toString());
        }
    }

    @Override
    public void rollback() {
        active = false;
    }

    @Override
    public void setRollbackOnly() {
        rollbackOnly = true;
    }

    @Override
    public boolean getRollbackOnly() {
        return rollbackOnly;
    }

    @Override
    public boolean isActive() {
        return active;
    }
}
