# keycloak-media-bridge (Tier 2 Guard SPI)

An optional Keycloak 26.x provider that lets the Jellyfin KeycloakSync plugin create media users, sync passwords and delete users **without** giving the `jellyfin-bridge` client any `realm-management` role. Keycloak itself checks the media-only policy, inside the same transaction as every change.

It contains two providers:

| Provider | SPI | ID | Purpose |
|---|---|---|---|
| `MediaBridgeResourceProvider` | `realm-restapi-extension` | `media-bridge` | REST API at `/realms/{realm}/media-bridge` |
| `MediaBridgeEventListenerProvider` | `eventsListener` | `media-bridge-events` | Signed webhooks for user, role and group changes |

Target: Keycloak **26.7.2** (Jakarta EE, Java 21).

## Build

```bash
./build.sh               # compile, run tests, package -> build/keycloak-media-bridge.jar
./build.sh --skip-tests
```

You only need Docker. The script copies `/opt/keycloak/lib` out of `quay.io/keycloak/keycloak:26.7.2` once (into `.kc-lib/`), then compiles and tests in `eclipse-temurin:21-jdk`. The tests run on plain `java` (`fr.fraserv.keycloak.mediabridge.TestRunner`) and don't need a test framework.

Sources compile with `-Xlint:all -Werror`, so any compiler warning fails the build. The script also checks that the jar contains `META-INF/beans.xml` and both SPI service files. The jar ships `beans.xml` so Keycloak 26 scans it for the `/media-bridge` JAX-RS resource. `MediaBridgeResourceProvider` is deliberately **not** annotated with `@jakarta.ws.rs.ext.Provider`: on a `RealmResourceProvider` sub-resource that makes Quarkus ArC try to CDI-instantiate the class (unsatisfied dependencies on `MediaBridgeConfig`, `MediaBridgePolicy`, `WebhookDispatcher`) and Keycloak fails to boot. Instances come from `MediaBridgeResourceProviderFactory.create(session)`. Verified live on Keycloak 26.7.2; the test suite asserts the annotation stays absent.

## Install

1. Copy `build/keycloak-media-bridge.jar` into `/opt/keycloak/providers/` and restart Keycloak. A plain `start` rebuilds automatically; with `start --optimized`, run `kc.sh build` first.
2. Configure it with environment variables on the Keycloak container, or with SPI options (see below).
3. In the realm, create the confidential client `jellyfin-bridge` with **Service accounts enabled** and **no** `realm-management` roles.
4. Create the `jellyfin-managed` group and the `jellyfin-user` / `seerr-user` realm roles.
5. Optional, for webhooks: go to Realm settings → Events → Event listeners and add `media-bridge-events`. Keep **Save admin events** on as well: the plugin's Tier 1 poller and the audit trail rely on stored admin events.

## Configuration

Each value is resolved from the SPI option first, then the environment variable, then the default.

| Env var | SPI option key | Default |
|---|---|---|
| `MEDIA_BRIDGE_CLIENT_ID` | `client-id` | `jellyfin-bridge` |
| `MEDIA_BRIDGE_MANAGED_GROUP` | `managed-group` | `jellyfin-managed` |
| `MEDIA_BRIDGE_ALLOWED_ROLES` | `allowed-roles` | `jellyfin-user,seerr-user` |
| `MEDIA_BRIDGE_ALLOWED_GROUPS` | `allowed-groups` | value of managed group |
| `MEDIA_BRIDGE_WEBHOOK_URL` | `webhook-url` | unset (webhooks off) |
| `MEDIA_BRIDGE_WEBHOOK_SECRET` | `webhook-secret` | unset (webhooks off) |

SPI option examples: `--spi-realm-restapi-extension--media-bridge--client-id=…` and `--spi-events-listener--media-bridge-events--webhook-url=…`. The two providers read their SPI options separately, so environment variables are the simplest way to configure both.

How the values are interpreted:

- The managed group is always added to the allowed groups.
- An allowed role is either a realm role name or `clientId/roleName` (split on the first `/`). The two are separate, typed namespaces: the allowlist entry `jellyfin-user` never matches a client role `someclient/jellyfin-user`, and the entry `someclient/jellyfin-user` never matches a realm role that happens to be named `someclient/jellyfin-user`. Realm role names containing `/` therefore can't be allowlisted.
- Privileged roles (`realm-management/*`, realm `admin`, realm `create-realm`, and in the `master` realm every `<realm>-realm` client role) are ignored if they appear in the allowlist. Keycloak logs a warning at startup, and `POST /users` refuses to grant them.
- Every group entry is an **exact full path**. `/media/jellyfin-managed` means exactly that group. A bare name such as `jellyfin-managed` means the **top-level** group `/jellyfin-managed`, never a group with the same name nested somewhere else (`/other/jellyfin-managed` does not match). Matching compares path segments, so a top-level group literally named `media/jellyfin-managed` doesn't match `/media/jellyfin-managed` either. Malformed entries (`/`, `/a//b`) match nothing.
- A webhook URL without a secret disables webhooks. Unsigned payloads are never sent.

## Media-only policy (`MediaBridgePolicy`)

A user can be changed through the bridge only if every check below passes. Otherwise the API returns `403` with every failed check listed in `refusalReasons`.

| Check | Refusal code |
|---|---|
| User exists | `USER_NOT_FOUND` |
| `enabled` | `USER_DISABLED` |
| `federationLink == null` | `FEDERATED_USER:<link>` |
| `serviceAccountClientLink == null` | `SERVICE_ACCOUNT` |
| Member of the managed group, by exact full path (directly or through a subgroup) | `NOT_IN_MANAGED_GROUP:<configured group>` |
| Group ancestry can be walked: no parent cycle, at most 256 levels | `GROUP_HIERARCHY_INVALID:<group id>` |
| Every group the user is in, including parent groups, is allowed (exact full path) | `NON_MEDIA_GROUP:/full/path` |
| Composite role graph has at most 10 000 effective roles | `ROLE_GRAPH_TOO_LARGE` |
| No realm role left over (see below) | `NON_MEDIA_REALM_ROLE:<role>` |
| No client role left over, across all clients | `NON_MEDIA_CLIENT_ROLE:<clientId>/<role>` |

Reasons are always listed in this order: account state, `NOT_IN_MANAGED_GROUP`, `GROUP_HIERARCHY_INVALID`, `NON_MEDIA_GROUP` (user's groups first, then their ancestors), `ROLE_GRAPH_TOO_LARGE`, realm roles (sorted), client roles (sorted).

The leftover roles are worked out like this:

1. Take the user's own role mappings, plus the mappings of every group and parent group.
2. Expand composite roles recursively. Roles are identified by id and typed as realm role or `(clientId, roleName)`; composite cycles are a valid graph and are de-duplicated.
3. **Privileged roles are refused first**: `realm-management/*`, realm `admin`, realm `create-realm` (and `<realm>-realm` client roles in the `master` realm). Nothing below can excuse them, not even a misconfigured `MEDIA_BRIDGE_ALLOWED_ROLES` or a polluted `default-roles-{realm}`.
4. Subtract the allowed roles **themselves** (typed match).
5. Subtract the expanded `default-roles-{realm}` baseline (`offline_access`, `uma_authorization`, `account/*`, …), matched by role id.
6. If anything remains, the user is refused.

An allowed role is subtracted only by itself. Whatever a composite allowed role pulls in still counts against the user.

Traversal never truncates silently. A group parent cycle, an ancestry deeper than 256 levels, or more than 10 000 effective roles makes the user ineligible (fail closed) instead of evaluating a partial view.

## REST API (`/realms/{realm}/media-bridge`)

Every endpoint, `/health` included, requires `Authorization: Bearer <access token>`, and the token must pass three checks:

- It was issued by this realm and verified by Keycloak's `AppAuthManager.BearerTokenAuthenticator`.
- `azp` (`issuedFor`) equals `MEDIA_BRIDGE_CLIENT_ID`.
- Its subject is that client's own service account, i.e. the token comes from `client_credentials`.

If the token is missing or invalid, the API returns `401 {"error":"unauthorized"}` with a `WWW-Authenticate` header. If the token is valid but for the wrong client or user, it returns `403 {"error": "..."}`.

All error bodies look like `{"error": "<message>", ...extra fields}`.

### User representation

```json
{
  "sub": "uuid",
  "username": "alice",
  "email": "alice@example.com",
  "firstName": "Alice",
  "lastName": null,
  "enabled": true,
  "emailVerified": false,
  "createdTimestamp": 1733400000000,
  "federated": false,
  "requiredActions": [],
  "inManagedGroup": true,
  "groups": ["/jellyfin-managed"],
  "effectiveRealmRoles": ["default-roles-homelab", "jellyfin-user", "offline_access", "uma_authorization"],
  "effectiveClientRoles": ["account/manage-account", "account/manage-account-links", "account/view-profile"],
  "eligibleForJellyfinMutation": true,
  "refusalReasons": []
}
```

`effective*Roles` list the full effective set, defaults included, sorted. Keycloak's JSON serializer may leave out fields whose value is `null`, so clients should treat a missing field as `null`. Service-account users are never returned: a lookup by id (`GET /users/{sub}`, `?sub=`, and the password/delete endpoints) answers `403 {"error":"Protected service account","reason":"SERVICE_ACCOUNT"}` — never `404`, so the bridge cannot mistake a service account for a deleted user. `?username=`/`?email=` lookups and listings simply leave them out.

### Endpoints

| Method & path | Request | Responses |
|---|---|---|
| `GET /health` | – | `200 {status:"ok", version:"1.0.0", realm, realmId, clientId, managedGroup, managedGroupExists, allowedRoles[], allowedGroups[], webhookConfigured, listenerEnabled, adminEventsEnabled}` |
| `GET /users?first=0&max=100` | lists members of the managed group (`max` is capped at 500) | `200 {first, max, count, rawCount, hasMore, users:[User]}`, or `412` if the managed group is missing. `rawCount` is the raw slice size before service accounts are filtered out; keep paging while `hasMore` is true, even when `count` is 0. |
| `GET /users?sub=…` \| `?username=…` \| `?email=…` | exact lookup of any non-service-account user | `200 {first:0, max:1, count:0\|1, rawCount, hasMore:false, users:[User]}`; `?sub=` of a service account is `403 SERVICE_ACCOUNT` |
| `GET /users/{sub}` | – | `200 User`, `404 {error:"User not found"}`, or `403 {error:"Protected service account", reason:"SERVICE_ACCOUNT"}` |
| `POST /users` | `{username*, email?, firstName?, lastName?, emailVerified?, roles?: [allowed roles], password? \| sendUpdatePasswordEmail?: true}` | see below |
| `PUT /users/{sub}/password` | `{password}` (`newPassword` also accepted) | see below |
| `DELETE /users/{sub}` | – | see below |

`GET /health` fields worth knowing:

- `realmId`: the immutable realm id; the bridge pins it and refuses webhooks whose `realmId` differs (a recreated realm with the same name).
- `managedGroupExists`: the managed group resolves by exact full path.
- `webhookConfigured`: the webhook URL **and** secret are set on the REST provider (env vars or SPI options).
- `listenerEnabled`: the realm actually has `media-bridge-events` in its event listeners. Webhooks for Keycloak admin/user events need both `webhookConfigured` and `listenerEnabled`. Bridge-originated webhooks (`kind: "bridge"`) need only `webhookConfigured`.
- `adminEventsEnabled`: the realm's **Save admin events** setting (the Tier 1 poller depends on it).

Responses for `POST /users`:

- `201` with the User representation plus `passwordSetup`, and a `Location` header. `passwordSetup` is one of:
  - `"none"`: no password and no email requested.
  - `"password_set"`: the password was validated and set as non-temporary.
  - `"email_queued"`: the user got the `UPDATE_PASSWORD` required action and the execute-actions email was queued. It is sent **only after the transaction commits**, so a rolled-back creation never emits an email. A send failure after commit is only logged; the user keeps `UPDATE_PASSWORD`.
  - `"email_failed"`: the user was created with `UPDATE_PASSWORD`, but the email link couldn't be prepared, so nothing was queued.
- `500 {error, reason:"CREDENTIAL_UPDATE_FAILED"}` if Keycloak's credential manager doesn't accept the password. The creation is rolled back.
- `400` for invalid input, a role that doesn't exist (`missingRoles`), or a password that fails the realm policy (`policyError`, `policyParameters`).
- `403` for a role outside the allowlist (`disallowedRoles`, `allowedRoles`), or when the new user wouldn't pass the policy, for example because of realm default groups (`refusalReasons`). In that case the creation is rolled back.
- `409 {error, field:"username"|"email"}`.
- `412` if the managed group is missing.

Responses for `PUT /users/{sub}/password`:

- `204` on success. The password is checked against the realm policy and set as non-temporary, and any pending `UPDATE_PASSWORD` required action is removed.
- `400` for a blank password or a policy failure.
- `500 {error:"Password could not be updated", reason:"CREDENTIAL_UPDATE_FAILED"}` if `credentialManager().updateCredential(...)` returns `false`. The transaction is rolled back and `UPDATE_PASSWORD` is kept.
- `403 {error, refusalReasons}`.
- `404`.

Responses for `DELETE /users/{sub}`:

- `204` on success. The user's sessions are removed (`removeUserSessions`), then the user is deleted through `UserManager`.
- `403 {error, refusalReasons}`.
- `404`.

Every create, password and delete attempt, whether it succeeds or is refused, writes a `media-bridge audit:` line to the Keycloak log.

## Webhooks

Webhooks are sent as `POST <MEDIA_BRIDGE_WEBHOOK_URL>` with `Content-Type: application/json` and these headers:

| Header | Value |
|---|---|
| `X-KC-Timestamp` | epoch **seconds** when this attempt was sent |
| `X-KC-Delivery-Id` | UUID, equal to `deliveryId` in the body and the same on every retry |
| `X-KC-Signature` | `sha256=` + lowercase hex of `HMAC-SHA256(key=UTF-8(secret), msg=UTF-8(X-KC-Timestamp + "." + rawBody))` |
| `X-KC-Event-Type` | same as `eventType` in the body |

The receiver should do four things:

- Recompute the signature over the **raw** body bytes and compare in constant time.
- Reject a timestamp more than ±60 s from its own clock.
- De-duplicate on `X-KC-Delivery-Id`.
- Return 2xx.

Retries happen on 5xx, 429 or network errors: up to 3 attempts, 0 s / 1 s / 4 s apart, each with a fresh timestamp and signature. Other 4xx responses are not retried.

Delivery is designed so it can't slow Keycloak down:

- Webhooks are queued only **after the Keycloak transaction commits**.
- One daemon thread sends them, from a queue capped at 512. When the queue is full, the webhook is dropped and a warning is logged. The plugin's reconciler covers the gap.
- Connect and request timeouts are 5 s.
- On shutdown, queued webhooks get up to 3 s to drain. After that the worker is interrupted and the number of dropped deliveries is logged.

Body:

```json
{
  "deliveryId": "8d0e…",
  "source": "keycloak-media-bridge",
  "version": "1.0.0",
  "kind": "admin | user | bridge",
  "eventType": "USER_CREATED | USER_UPDATED | USER_DELETED | USER_ROLES_CHANGED | USER_GROUPS_CHANGED | USER_PASSWORD_CHANGED | STRUCTURE_CHANGED",
  "userId": "uuid (absent for STRUCTURE_CHANGED)",
  "requiresFullReconcile": false,
  "realmId": "…",
  "realm": "homelab",
  "sourceEventId": "Keycloak event id (absent for kind=bridge)",
  "sourceEventType": "e.g. USER_DELETE, REALM_ROLE_MAPPING_CREATE, DELETE_ACCOUNT, MEDIA_BRIDGE_USER_DELETED",
  "resourcePath": "users/<uuid>/role-mappings/realm (admin and bridge only)",
  "occurredAt": 1733400000123,
  "actor": { "clientId": "…", "userId": "…" }
}
```

Bodies never contain passwords or admin-event representations.

| Source | Mapping |
|---|---|
| Admin `USER` | `CREATE` → `USER_CREATED`, `DELETE` → `USER_DELETED`, `…/reset-password` → `USER_PASSWORD_CHANGED`, anything else → `USER_UPDATED` |
| Admin `REALM_ROLE_MAPPING` / `CLIENT_ROLE_MAPPING` on `users/{id}/…` | `USER_ROLES_CHANGED` |
| Admin `GROUP_MEMBERSHIP` on `users/{id}/groups/…` | `USER_GROUPS_CHANGED` |
| Admin `GROUP`, `REALM_ROLE`, `CLIENT_ROLE`, `REALM` (default roles/groups, settings), `CLIENT`, and group role mappings | `STRUCTURE_CHANGED`, `requiresFullReconcile: true` |
| User event `DELETE_ACCOUNT` (Account Console self-delete) | `USER_DELETED` |
| User event `UPDATE_PROFILE`, `UPDATE_EMAIL`, `VERIFY_EMAIL` (Account Console / required actions) | `USER_UPDATED` |
| User event `UPDATE_PASSWORD`, or `UPDATE_CREDENTIAL` with `credential_type=password` | `USER_PASSWORD_CHANGED` |
| Bridge's own create, password and delete (`kind: "bridge"`) | `USER_CREATED`, `USER_PASSWORD_CHANGED`, `USER_DELETED` |

Changes made through the bridge don't produce Keycloak admin events, which is why the bridge sends its own `kind: "bridge"` webhooks for them.

## Notes and limits

- **Default role baseline:** whatever an admin adds to `default-roles-{realm}`, other than the privileged roles listed above, counts as baseline for every user. Review the default roles when you turn this provider on.
- **Concurrency (TOCTOU):** each mutation re-checks the policy inside the same Keycloak database transaction that performs it. That narrows the window but is **not** serializable locking: an admin who grants a role or group to the same user in a concurrent transaction, committing between the bridge's check and its commit, isn't seen. The next read, webhook or reconcile shows the user as ineligible again, and the bridge refuses further changes.
- **Default groups:** `addUser` applies the realm's default groups. If one of them is outside the allowlist, `POST /users` fails with `403` and nothing is created.
- **Single-user lookups:** they can return users outside the managed group (marked `eligibleForJellyfinMutation:false`), because linking needs them. Listing without a lookup is limited to the managed group.
