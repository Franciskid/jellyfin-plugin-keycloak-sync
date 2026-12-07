# Keycloak Sync for Jellyfin

Use your Keycloak accounts to sign in to Jellyfin on every client: Fire TV, Swiftfin, Streamyfin, Kodi, Seerr, and the web client. People type their normal username and password, without Quick Connect workarounds and without running a separate LDAP server.

When you remove someone's access or delete their account in Keycloak, Jellyfin disables their profile (keeping their watch history) and revokes Seerr access. When you turn on outbound sync for a family or media-only user, password changes and account provisioning stay in sync between Jellyfin, Keycloak, and Seerr, while at least one local break-glass administrator stays local and administrators can never be disabled, deleted, or modified in Keycloak by the plugin.

`Jellyfin 12.0+` · `Keycloak 24–26+` · `no LDAP server` · `single DLL` · `shadow mode by default` · `optional Seerr sync`

## Why this plugin exists

Most Jellyfin TV and mobile apps (official Fire TV / Android TV, Swiftfin, Streamyfin, Infuse) only support Jellyfin username/password sign-in and Quick Connect. They cannot open a Keycloak OIDC browser flow on their own.

If you want one Keycloak password across your homelab and your TV apps, you previously had to pick between three awkward workarounds: force family members to pair every TV with Quick Connect, host and sync a separate LDAP directory next to Keycloak, or give up password sync and lifecycle management completely.

This plugin talks straight to Keycloak from Jellyfin. At least one enabled administrator always stays on Jellyfin's local sign-in so a Keycloak outage can never lock you out (additional administrators can link to Keycloak for sign-in while auto-disable, auto-delete, and outbound Keycloak writes stay blocked), and every outbound write requires both a per-user opt-in switch and proof that the Keycloak account only holds media roles.

## How it differs from existing plugins

| Plugin | TV / mobile password sign-in | Extra directory server | Per-user JF → KC password sync | Provisioning, role sync, and Seerr | Double-security guard for admins and multi-app users |
|---|---|---|---|---|---|
| **Keycloak Sync (this repo)** | Yes (Keycloak Direct Access Grants) | None | Yes (per user, opt-in) | Yes (Keycloak, Jellyfin, and Seerr) | Yes (per-user switch + media-only role/group check, enforced in Keycloak with Guard SPI) |
| **be-nj/jellyfin-sso / K0lin SSO** | No (browser OIDC only; TVs need Quick Connect) | None | No | Sign-in JIT and group mapping only | Exclude-from-sync checkbox for web SSO |
| **jellyfin-plugin-ldapauth** | Yes | Requires LLDAP or OpenLDAP + Keycloak federation | Global flag only (single privileged bind DN) | No Keycloak/Seerr lifecycle | None inside the plugin |
| **ThetaDev keycloak-auth** | Yes | None | No (`ChangePassword` throws `NotImplementedException`) | Basic JIT create and disable at login | None |

Existing Keycloak passwords keep working right away. Moving to LDAP forces password resets because Keycloak cannot export salted password hashes to an external directory.

Giving Jellyfin realm-wide `manage-users` access on a shared realm lets a compromised media server reset your admin password. This plugin separates read-only sign-in and inbound sync (works on stock Keycloak with zero Keycloak add-ons) from outbound writes, which require either a dedicated media realm or the optional `keycloak-media-bridge.jar` Guard SPI enforcing media-only rules inside Keycloak itself.

## How it works

1. Sign-in uses Keycloak's Direct Access Grant (`grant_type=password`) on a dedicated `jellyfin-auth` client. The plugin verifies the token signature against Keycloak's JWKS, checks the issuer, `azp`, `sub`, and `jellyfin-user` role, then revokes the Keycloak session right away so TV logins do not leave dangling SSO sessions behind.
2. Linking existing Jellyfin users binds each profile to an immutable Keycloak `sub` UUID instead of matching by username. Watch history, favorites, and resume positions stay intact, and unlinked accounts cannot be hijacked by email or username collisions.
3. Inbound sync (Keycloak to Jellyfin and Seerr) polls Keycloak admin events every 30 seconds, accepts optional signed webhooks from the Guard SPI, and runs a 15-minute reconciliation task as a safety net. Removing `jellyfin-user` sets `IsDisabled` and ends live playback sessions without deleting device tokens, so TVs resume without signing in again if you restore the role later.
4. Outbound sync (Jellyfin to Keycloak) is off by default. With the optional Guard SPI (or a verified dedicated realm), you can create media users from the dashboard, turn on per-user Jellyfin-to-Keycloak password sync, and allow deleting media-only accounts from Jellyfin. The instant a user receives any non-media role or group in Keycloak (for example `media-admin` or `camera-users`), both Jellyfin and Keycloak refuse password sync and deletion automatically.
5. Seerr sync follows the `seerr-user` role: adding the role imports the user into Seerr with your default permissions, and removing it strips permissions to 0 (or deletes the Seerr user, if you pick that option). Seerr administrators are never touched.

## Install

In Jellyfin, open **Dashboard → Plugins → Repositories** and add:

```
https://raw.githubusercontent.com/Franciskid/jellyfin-plugin-keycloak-sync/main/manifest.json
```

Install **Keycloak Sync** from the catalog, restart Jellyfin, and open **Dashboard → Plugins → Keycloak Sync**.

To build from source instead, run `./build.sh` (uses Docker with the .NET 10 SDK) and copy `dist/KeycloakSync/` into `<jellyfin-config>/plugins/KeycloakSync_1.0.0.0/`.

## Setting it up

The settings page has three tabs: **Setup**, **Diagnostics**, and **Users & Sync**.

1. Open **Setup**, enter your Keycloak URL and realm, and click **Save & test discovery**. Add an internal URL if Jellyfin talks to Keycloak over a private Docker network while keeping your public issuer.
2. Download the generated **Partial Import** JSON (or copy the `kcadm.sh` script) and import it in Keycloak under **Realm settings → Action → Partial import**. That creates `jellyfin-auth`, `jellyfin-bridge` (read-only `realm-management` roles only), the `jellyfin-user` and `seerr-user` roles, and the `/jellyfin-managed` group.
3. Paste both client secrets into the **Secrets** section. Secrets are stored in `<jellyfin-data>/keycloak-sync/secrets.json` (mode `0600`) or supplied via `JELLYFIN_KEYCLOAK_*` environment variables, never in Jellyfin's plugin XML.
4. Turn on **Save admin events** in Keycloak under **Realm settings → Events → Admin events settings** for 30-second revocation sync.
5. Open **Diagnostics** and run the **Health check**. It tests OIDC discovery, JWKS, real read endpoints, roles, the managed group, brute-force settings, required actions, Seerr (`localLogin` / `newPlexLogin` warnings), and coexisting plugins such as ShareLinks. Use the **Dry-run simulator** to test any account without changing anything.
6. Open **Users & Sync**. Use **Find matching accounts** to match existing Jellyfin and Keycloak users with the same name and choose which ones to link (switching them from their local Jellyfin password to their Keycloak password while keeping watch history and paired devices), or leave them unlinked to keep separate passwords. On Keycloak 26 realms with the default user profile enabled, fill in email, first name, and last name when creating a media user so password sign-in works right away. The plugin starts in **Preview mode (Shadow mode)**: manual linking and Keycloak sign-in work right away, while automatic Keycloak → Jellyfin/Seerr sync only previews what it would do until you click **Approve & switch to enforce**.

To turn on password sync, account creation, and account deletion on a shared realm (such as `homelab`), drop the optional [keycloak-media-bridge.jar](keycloak-spi/README.md) into Keycloak's `providers/` folder and set `OutboundMode` to **Guard SPI**. The plugin detects `/realms/<realm>/media-bridge/health` automatically and enables signed webhooks.

## Safety rails

- Break-glass admin protection: at least one enabled Jellyfin administrator must always stay on local sign-in so a Keycloak outage cannot lock you out. Additional administrators may be linked to Keycloak for sign-in, while automatic disable, automatic delete, Seerr sync, password push, and Keycloak deletion remain blocked for all administrators.
- Preview mode (Shadow mode) is on by default on a fresh install: manual linking and Keycloak sign-in work right away, while automatic inbound sync only previews planned actions until you approve Enforce mode. Hard deletion of Jellyfin accounts on Keycloak deletion is off by default (accounts are only disabled unless you opt in and wait through the 14-day grace period).
- A latching circuit breaker halts enforcement if a cycle would delete more than one user or disable more than 10% of linked users inside the rolling window. Approving a halted batch requires quoting its plan hash.
- Unknown usernames fail locally without calling Keycloak (when JIT is off), paired with per-username and per-IP rate limits so public login attempts cannot lock out other Keycloak users via brute-force detection.
- Uninstalling or reverting is one button: **Revert all users to local sign-in** moves linked users back to Jellyfin's default provider, clears pending reset PINs, rotates their local password hashes so stale pre-migration passwords never work again, and suspends inbound sync.

## Known limits

- Browser-redirect OIDC ("Sign in with Keycloak" button) is not in version 1.0. Accounts that rely on interactive Passkeys or WebAuthn should keep local sign-in or pair via Quick Connect until browser OIDC is added.
- Custom Keycloak required actions that trigger outside browser flows (such as an unguarded post-login enrollment prompt) cause Direct Access Grants to return `Account is not fully set up`. The Health check detects this and prints Keycloak's exact error description.
- Outbound mutations on a shared Keycloak realm require the optional `keycloak-media-bridge.jar` Guard SPI. Shared-realm stock `manage-users` writes are refused on purpose.
- In Seerr, stripping permissions to `0` blocks new requests while an existing 30-day session cookie can still browse `/discover`. Turn off `localLogin` and `newPlexLogin` in Seerr; the Health check flags both if left on.
- Jellyfin 12's `CreateUserAsync` writes a new user row before returning, so freshly provisioned accounts are disabled with a scrambled hash in the very next write.

## Compatibility

Requires Jellyfin **12.0+** (`targetAbi 12.0.0.0`, .NET 10) and Keycloak **24–26+**. Tested against Jellyfin 12.4.0, Keycloak 26.7.2, and Seerr 3.5.2. Works alongside ShareLinks (automatically reads its guest prefix and excludes temporary guest accounts).

## For developers

Full configuration tables, Guard SPI and webhook wire contracts, secret environment variables, and the emergency SQLite revert procedure live in [docs/reference.md](docs/reference.md). Guard SPI build instructions live in [keycloak-spi/README.md](keycloak-spi/README.md).

Run the test suite and deterministic Release build:

```sh
./build.sh --test
```

## License

Made by [Franciskid](https://github.com/Franciskid). Licensed under the [GPL-3.0](LICENSE), like most Jellyfin plugins.
