package fr.fraserv.keycloak.mediabridge;

import java.util.List;

/**
 * Outcome of {@link MediaBridgePolicy}. {@code reasons} is empty exactly when
 * {@code eligible} is true; otherwise it lists every refusal as
 * {@code CODE} or {@code CODE:detail} (see {@link MediaBridgePolicy} constants).
 */
public record EligibilityResult(boolean eligible, List<String> reasons) {

    public EligibilityResult {
        reasons = List.copyOf(reasons);
    }

    public static EligibilityResult fromReasons(List<String> reasons) {
        return new EligibilityResult(reasons.isEmpty(), reasons);
    }
}
