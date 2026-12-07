# Keycloak Sync for Jellyfin

Users sign in to Jellyfin with their Keycloak account on every client (web, TV, mobile, Kodi and anything else that only knows username and password). Changes made in Keycloak (disabling, re-enabling, deleting an account, the Jellyfin and Seerr roles) flow back to Jellyfin and Seerr safely.

- **Sign-in**: a Jellyfin authentication provider validates the password against Keycloak with the Direct Access Grant on a dedicated `jellyfin-auth` client. It verifies the access token signature (JWKS), issuer, `azp`, `typ`, `sub` and the `jellyfin-user` role, then revokes the Keycloak session immediately.
- **Administrators always stay on local sign-in.** The plugin refuses to touch them, so you cannot lock yourself out.
- **Keycloak → Jellyfin**: the admin-events poller, an optional signed webhook and a periodic full reconcile keep Jellyfin in step with Keycloak. The plugin starts in **shadow mode** and only logs what it would do. A latching circuit breaker, a two-observation delete confirmation and a grace period protect against mass changes. A deleted Keycloak account only **disables** the Jellyfin user unless you turn on hard deletes.
- **Jellyfin → Keycloak** is optional and gated. It covers creating media users, password sync and deletes. These need an outbound backend (ideally the Guard SPI), and every change must pass a media-only audit (the P0-6 guard). The guard refuses federated accounts, service accounts, accounts outside the managed group, and accounts holding any role beyond the media roles and the Keycloak defaults.
- **Seerr**: holding the `seerr-user` role imports the user into Seerr and grants the default permissions. Removing the role revokes them, or optionally deletes the Seerr user. Seerr admins are never touched.

Requires Jellyfin **12.x** (`targetAbi 12.0.0.0`, .NET 10) and Keycloak 24 or newer. The release ZIP contains a single DLL: the plugin has no third-party dependencies.

## Install

1. Build with `./build.sh`, which uses Docker and the .NET 10 SDK image. You can also add the repository URL of `manifest.json` in *Dashboard › Plugins › Repositories*.
2. Copy `dist/KeycloakSync/` to `<jellyfin-config>/plugins/KeycloakSync_1.0.0.0/` and restart Jellyfin.
3. Open *Dashboard › Plugins › Keycloak Sync*.

## Setup (tab 1)

1. **Connection**: enter the public Keycloak URL and the realm. Add an internal URL if Jellyfin reaches Keycloak over a private network, for example `http://keycloak:8080`. Discovered endpoints are rewritten to it, while the expected issuer stays the public one. Click **Save & test discovery**.
2. **Create the Keycloak objects**: download the *Partial Import* JSON and import it in *Realm settings › Action › Partial import*, choosing "Skip" for existing resources. You can run the equivalent `kcadm.sh` script instead. Either one creates:
   - the `jellyfin-auth` client (confidential, **Direct Access Grants only**),
   - the `jellyfin-bridge` client (service account only), with the read-only `realm-management` roles `view-users`, `query-users`, `query-groups`, `query-clients`, `view-clients` and `view-events`, plus the optional `view-realm`. `view-clients` is required: the media-only audit pages every client to resolve client-role composites and refuses (`INCOMPLETE_CLIENT_AUDIT`) when it cannot,
   - the realm roles `jellyfin-user` and `seerr-user`,
   - the group `jellyfin-managed`.

   > Partial import with "Skip" can skip the role mappings of a service-account user that Keycloak already created. The health check detects missing bridge roles and prints the exact `kcadm.sh add-roles` line to fix them.
   >
   > The `kcadm.sh` script uses `$KCADM` (default `kcadm.sh`) for every call and single-quotes every value. It refuses to generate when a realm, client, role or group name contains anything other than letters, digits, space and `._@:-`.
3. **Secrets**: copy both client secrets from *Clients › … › Credentials* into the plugin.
4. In Keycloak, enable **admin events** (*Realm settings › Events › Admin events settings › Save events*). This gives near-real-time sync; without it the plugin falls back to the periodic reconcile. Also enable **brute-force detection**.
5. Run the **health check** (tab 2) and fix anything red.
6. Link users (tab 3): link existing Jellyfin users to their Keycloak accounts, or create new media users.
7. Review the shadow-mode plan in tab 3, then click **Approve & switch to enforce**.

## Secrets

Secrets never go into the plugin XML configuration. They live in `<jellyfin-data>/keycloak-sync/secrets.json`, which is written atomically with mode `0600` in a `0700` folder. Environment variables override the file:

| Secret | Environment variable |
|---|---|
| Sign-in client secret | `JELLYFIN_KEYCLOAK_AUTH_SECRET` |
| Bridge client secret | `JELLYFIN_KEYCLOAK_BRIDGE_SECRET` |
| Seerr API key | `JELLYFIN_KEYCLOAK_SEERR_API_KEY` |
| Webhook HMAC secret | `JELLYFIN_KEYCLOAK_WEBHOOK_SECRET` |

The dashboard only ever shows whether each secret is set and where it comes from.

Other files in the same folder: `links.json` (Jellyfin ↔ Keycloak links), `sync-state.json` (pinned issuer, admin-events high-water mark, 404 observations, pending and halted actions, breaker window, pending Seerr cleanups, alerts) and `audit.jsonl` (rotated at 5 MB, 3 generations kept). Every file is `0600` and the folder `0700`; looser modes found at startup are tightened and logged as a warning.

If `sync-state.json` cannot be read, inbound sync **halts** (it is never silently reset, which would forget the pinned issuer and the breaker). The dashboard shows the error; *Re-pin issuer* moves the corrupt file aside and starts fresh.

## Settings worth knowing

| Setting | Default | Meaning |
|---|---|---|
| `ShadowMode` | on | Inbound sync only plans and logs. |
| `EnableInboundHardDelete` | **off** | A confirmed Keycloak deletion only disables the Jellyfin user. When on, the user is deleted after `DeleteGracePeriodDays` (14). The dashboard asks for a typed confirmation before saving it on. Users confirmed deleted while it was off can be deleted on the first sync after you turn it on (still subject to the circuit breaker). |
| `NotFoundConfirmationMinutes` | 5 | Minimum time between the two "User not found" observations (never less than 5 minutes, whatever is configured). |
| `CircuitBreakerWindowMinutes` | 60 | Rolling window: destructive actions applied by any cycle within it count toward the breaker limits. |
| `AllowUnresolvedAliasLogin` | **off** | When off, a sign-in name must be the Jellyfin username. When on, an unknown name may resolve to a linked user through its Keycloak username or email. |
| `AcknowledgeDedicatedRealm` | off | Informational only. `DedicatedRealm` outbound mode is used only when the plugin verifies that every realm user is in the managed group. |
| `AcknowledgeInterlockOnly` | off | Informational only. It no longer unlocks `FineGrainedV2` or `ManageUsersInterlockOnly`, which are refused. |

## Outbound tiers

| Tier | `OutboundMode` | What the bridge can do | Who enforces "media-only" |
|---|---|---|---|
| Tier 1 read-only (default) | `Disabled` | Read users, groups, roles, events | — (no outbound changes) |
| **Tier 2 Guard SPI (recommended)** | `GuardSpi` | Create, set the password of, and delete media users through `/realms/{realm}/media-bridge` | **Keycloak (server side)** plus the plugin |
| Dedicated realm | `DedicatedRealm` | `manage-users` in a realm that only holds media users | Realm boundary plus the plugin. Only used when verified (Keycloak's `/users/count`, which already excludes service accounts, equals the human members of the managed group); never for `master`. An acknowledgement does not replace the check. |
| FGAP v2 ⛔ | `FineGrainedV2` | — | **Refused**: the plugin cannot read the permission scope back. Use the Guard SPI. |
| Interlock only ⛔ | `ManageUsersInterlockOnly` | — | **Refused**: `manage-users` on a shared realm is an unrestricted write credential. Use the Guard SPI. |

Any doubt fails closed: an unhealthy or mismatched Guard SPI or an unverified dedicated realm disables outbound changes. **Outbound changes on a shared realm require the Tier 2 Guard SPI.**

The plugin re-checks the media-only guard right before every outbound change, using fresh effective roles (composites included) for every client and the managed-group membership. The admin roles `admin`, `realm-admin` and `create-realm`, and every role of the `realm-management`, `master-realm` and `*-realm` clients, are always blockers, even when they are part of the realm's default roles.

On the stock backends a new user is created **disabled with no password**, audited, and only then given a password and enabled; if the audit fails the account is deleted again. `emailVerified` is never set.

Per-user switches (*password sync*, *Keycloak delete*) cannot be turned on for Jellyfin administrators or for a Keycloak account that the media-only audit does not currently pass; the server re-checks this, not only the dashboard.

## Guard SPI contract (`{realm base}/media-bridge`)

All calls use the bridge service-account bearer token and JSON bodies. Errors are `{"error":"…", …}`. Every response is mapped through an explicit DTO; a malformed payload is a protocol error, never a default.

| Call | Response |
|---|---|
| `GET /health` | 200 `{"status","version","realm","realmId","clientId","managedGroup","managedGroupExists","allowedRoles","allowedGroups","webhookConfigured","listenerEnabled","adminEventsEnabled"}`. 404 = SPI not installed; 401/403 = bridge token refused; 5xx or `status`≠`ok` = unhealthy. Writes are refused unless the realm, client, managed group and roles match the plugin configuration. |
| `GET /users?first=&max=` | `{"first","max","count","users":[…]}` of managed-group members (default 100, max 500). Paging continues until an empty page (service accounts are filtered out, so a short page is not the end). 412 when the managed group is missing. |
| `GET /users?sub=` / `?username=` / `?email=` | The same envelope with 0 or 1 user (exact lookup). |
| `GET /users/{sub}` | The flat user with `eligible`, `refusalReasons`, `groups`, `effectiveRealmRoles`, `effectiveClientRoles`. The returned `sub` must equal the requested one. 404 `{"error":"User not found"}`. |
| `POST /users` with `{"username","email","firstName","lastName","roles":[…],"password"}` or `"sendUpdatePasswordEmail":true` | Exactly 201 with `Location`, the flat user and `passwordSetup` (`none`, `password_set`, `email_queued`, `email_failed`). 400/403/409/412/500 keep their structured error. |
| `PUT /users/{sub}/password` with `{"password":"…"}` | Exactly 204; 400/403/404/500 are reported as such. |
| `DELETE /users/{sub}` | Exactly 204; 400/403/404/500 are reported as such. |

Only `{"error":"User not found"}` on a 404 counts as "the user is gone". Any other 404, such as "Realm not found" or a missing path, never triggers a deletion.

## Webhook contract

Set `POST {jellyfin}/KeycloakSync/Webhook` as the Guard SPI webhook URL and turn on **Accept signed webhooks**. Use the same secret on both sides; the *Generate* button makes a 256-bit hex secret.

Headers:

- `X-KC-Timestamp`: Unix seconds; must be within ±60 s.
- `X-KC-Delivery-Id`: a unique id; must equal the body's `deliveryId`.
- `X-KC-Event-Type`: must equal the body's `eventType`.
- `X-KC-Signature`: `sha256=` followed by the lowercase hex of `HMAC-SHA256(secret, "{timestamp}.{raw body}")`, compared in constant time. The `sha256=` prefix is required.

Test vector (shared with the Java SPI tests): secret `test-secret`, timestamp `1700000000`, body `{"deliveryId":"d-1","eventType":"USER_DELETED"}` gives `sha256=a0c0167ad91ea2136991c84e9dd27a8e205b02f4f28be604665cdd7704f24a1f`.

Body: `{"deliveryId","source":"keycloak-media-bridge","version","kind":"admin|user|bridge","eventType","userId","requiresFullReconcile","realmId","realm","sourceEventId","sourceEventType","resourcePath"}`. `eventType` is one of `USER_CREATED`, `USER_UPDATED`, `USER_DELETED`, `USER_ROLES_CHANGED`, `USER_GROUPS_CHANGED`, `USER_PASSWORD_CHANGED` or `STRUCTURE_CHANGED`.

Processing order:

1. Signature and timestamp. Failure → **401**.
2. The body is parsed and validated; `deliveryId` and `eventType` must match the headers and `realm` must be the configured realm. Once the immutable realm id is pinned (learned from the Guard SPI's `/health` or the realm metadata), `realmId` must match it too. Failure → **400**.
3+4. Deduplication and admission are one atomic step: a delivery id already admitted in the replay window → **204** without work; otherwise the event is queued → **204**. If the queue is full → **503** and nothing is recorded, so Keycloak's retry is accepted. A concurrent copy of the same id is never answered 204 before (or without) a successful admission.
5. In the background: `requiresFullReconcile` or `STRUCTURE_CHANGED` runs a full reconcile. Every other event re-reads that user from Keycloak. Only `USER_DELETED` followed by a fresh "User not found" counts as a deletion observation.

The payload is never trusted for a decision: it only triggers a fresh read from Keycloak. The body is capped at 64 KB (**413** above). When webhooks are off the endpoint returns 404.

## Safety rails

- **Shadow mode** (on by default) plans and logs without changing anything.
- **Circuit breaker**: by default more than 1 deletion (Seerr deletions included), or more than max(2, 10 %) disables, within the rolling `CircuitBreakerWindowMinutes` halts the batch. The breaker **latches**: nothing destructive runs until an administrator approves. Approval must quote the halted plan's hash (shown on the dashboard) together with `APPROVE`. Every halted user is then re-read and re-planned, and only actions that are still planned at the same link revision run.
- **Stale plans**: every action carries the link revision it was planned against. Linking, unlinking, switching provider, changing a per-user switch or reverting bumps the revision, and an action planned against an old revision is refused at apply time — re-checked again **inside the per-user lock** (link, Keycloak id, revision, suspension, provider, administrator) right before the write, so a relink or revert that lands in between is never overridden. Each user is observed once per cycle; an indeterminate lookup is a cycle error, so the admin-events cursor does not move past it.
- **Seerr cleanups** of deleted users are persisted before the Jellyfin delete and retried later. Pending cleanups appear in the Shadow Mode preview, count toward the circuit breaker, and are never executed in Shadow Mode or while the breaker is tripped.
- **Deletes** need two "User not found" observations at least 5 minutes apart (server-side minimum) from the pinned issuer, or a confirming `USER_DELETED` webhook followed by a fresh 404. The Jellyfin user is then disabled. With `EnableInboundHardDelete` it is deleted after the 14-day grace period, but only after a strict teardown (sessions, devices, Seerr) and never for an administrator.
- **Issuer pinning**: each cycle uses one snapshot of the connection settings. Discovery endpoints must stay on the configured public or internal host and realm path. If the realm's issuer changes, sync stops until you re-pin it. The immutable realm id is pinned the same way (Guard SPI health); a different id halts sync. *Re-pin issuer* also clears the realm-id pin, every 404 observation, deletion deadline and the circuit breaker, since they were observed against the old identity.
- **Revert all** suspends inbound enforcement for the reverted users, so a later cycle cannot disable them again. Every revert replaces the stored local hash in the same write that switches the provider (so a pre-migration password never works again, even for the last enabled user, which cannot be disabled first), then rotates it through Jellyfin and re-reads the user before re-enabling it.
- Users disabled by Jellyfin itself (too many failed logins) are shown as "Locked by Jellyfin" and are never re-enabled by the plugin.
- ShareLinks guests (the `share-` prefix, read live from its configuration), hidden users and administrators are excluded from the native create and delete hooks.
- **Use local** and **Unlink** on one user keep the Jellyfin password they had before linking when it is still stored (a real Jellyfin hash, not one the plugin generated, on a user that was on Jellyfin's default sign-in before the link); the provider switch is then one write. Otherwise, and always for *Revert all*, the random-password revert above runs.
- Users created from the dashboard or by JIT sign-in start **disabled** in Jellyfin. They get a random local password, then the Keycloak providers, and are enabled only after that. Linking a user or switching its provider invalidates pending Jellyfin password-reset PINs.
- Sign-in, health-probe and dry-run sessions are revoked in Keycloak immediately; a failed logout is logged with its context.

## Emergency: back to local sign-in

**From the dashboard**: open tab 3 › *Revert all users to local sign-in…* and type `REVERT ALL`. Every Keycloak user moves back to Jellyfin's default provider with a new random password; set passwords in *Dashboard › Users*.

**If Jellyfin's dashboard is unreachable** (administrators still sign in locally, so this should be rare):

1. Stop Jellyfin.
2. Back up the database: `cp /config/data/jellyfin.db /config/data/jellyfin.db.bak`
3. **Disable** every Keycloak user, then switch them back to the default providers, in one transaction. Their old local password hash may be stale, empty or guessable, so they must not be able to sign in until you set a new one. `Kind=2` is Jellyfin's `IsDisabled` permission; check the column names with `sqlite3 /config/data/jellyfin.db ".schema Permissions"` first.

   ```sh
   sqlite3 /config/data/jellyfin.db <<'SQL'
   BEGIN;
   UPDATE Permissions SET Value = 1
     WHERE Kind = 2
       AND UserId IN (SELECT Id FROM Users WHERE AuthenticationProviderId = 'Jellyfin.Plugin.KeycloakSync.Auth.KeycloakAuthenticationProvider');
   UPDATE Users
     SET AuthenticationProviderId = 'Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider',
         PasswordResetProviderId  = 'Jellyfin.Server.Implementations.Users.DefaultPasswordResetProvider'
     WHERE AuthenticationProviderId = 'Jellyfin.Plugin.KeycloakSync.Auth.KeycloakAuthenticationProvider';
   COMMIT;
   SQL
   ```

4. Optionally remove the plugin folder `<config>/plugins/KeycloakSync_*`.
5. Start Jellyfin. For each reverted user, **set a new password** in *Dashboard › Users*, then untick *Disable this user*.

Paths differ by install. Docker images usually use `/config/data/jellyfin.db`; Debian packages use `/var/lib/jellyfin/data/jellyfin.db`.

## Forgot password

The plugin's password-reset provider never resets anything in Jellyfin. It points the user to the Keycloak account console (`{public URL}/realms/{realm}/account`), and "Forgot password?" on the Keycloak login page handles the rest.

## Development

- `./build.sh` builds in Docker and produces `dist/KeycloakSync/`, `dist/keycloak-sync_<version>.zip` and its `.md5`. Paste the MD5 into `manifest.json`.
- `./build.sh --test` first runs `Jellyfin.Plugin.KeycloakSync.Tests` and fails if the project is missing or any test fails.
