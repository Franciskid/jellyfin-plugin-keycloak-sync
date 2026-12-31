# Keycloak Sync for Jellyfin: Keycloak authentication for TV, mobile, and web clients

Keycloak Sync is a Jellyfin authentication plugin that lets users sign in with their Keycloak
username and password on every client: Fire TV, Android TV, Swiftfin, Streamyfin, Infuse, Kodi,
Seerr (formerly Jellyseerr/Overseerr), and Jellyfin Web. Clients connect directly without Quick
Connect workarounds and without running a separate LDAP server such as LLDAP or OpenLDAP.

When you disable an account or remove its `jellyfin-user` role in Keycloak, the plugin disables
the Jellyfin profile (keeping watch history and paired devices) and revokes Seerr access. With the
optional `keycloak-media-bridge.jar` Guard SPI installed on Keycloak, you can also migrate existing
local Jellyfin users into Keycloak in bulk while keeping their PBKDF2 passwords, grant media roles
from Jellyfin, and turn on per-user Jellyfin-to-Keycloak password sync for dedicated media accounts.

`Jellyfin 12.0+` · `Keycloak 24-26+` · `no LDAP server` · `TV & mobile sign-in` · `PBKDF2 password migration` · `optional Seerr sync`

## Why this plugin exists

Most Jellyfin TV and mobile apps (Fire TV, Android TV, Swiftfin, Streamyfin, Infuse) only support Jellyfin username/password sign-in and Quick Connect. They can't open a Keycloak OIDC browser flow on their own.

Before this plugin, sharing one Keycloak password across homelab apps and TV clients meant choosing among three awkward compromises: pair every TV with Quick Connect, run and sync a separate LDAP directory next to Keycloak, or give up password sync and lifecycle management altogether.

Keycloak Sync talks directly to Keycloak from Jellyfin. At least one enabled administrator always stays on Jellyfin's local sign-in so a Keycloak outage can't lock you out. Additional administrators can link to Keycloak for sign-in, and every outbound write to Keycloak requires both a per-user opt-in switch and proof that the Keycloak account holds only media roles.

## How it compares with existing plugins

| Plugin | TV and mobile password sign-in | Extra directory server | Existing Jellyfin password migration | Per-user JF → KC password sync | Provisioning, role sync, and Seerr | Guard for admins and multi-app accounts |
|---|---|---|---|---|---|---|
| **Keycloak Sync (this repo)** | Yes (Direct Access Grants) | None | Yes (PBKDF2 hash import via Guard SPI) | Yes (per user, opt-in) | Yes (Keycloak, Jellyfin, Seerr, direct role grant) | Yes (per-user switch + media-only check enforced in Keycloak with Guard SPI) |
| **be-nj/jellyfin-sso / K0lin SSO** | No (browser OIDC only; TVs need Quick Connect) | None | No | No | Sign-in JIT and group mapping only | Exclude-from-sync checkbox for web SSO |
| **jellyfin-plugin-ldapauth** | Yes | Requires LLDAP or OpenLDAP + Keycloak federation | No | Global flag only (single privileged bind DN) | No Keycloak/Seerr lifecycle | None inside the plugin |
| **ThetaDev keycloak-auth** | Yes | None | No | No (`ChangePassword` throws `NotImplementedException`) | Basic JIT create and disable at sign-in | None |

Existing Keycloak passwords keep working right away, and existing local Jellyfin users can migrate to Keycloak without resetting their passwords (via PBKDF2 hash import through the Guard SPI). Moving to LDAP forces password resets because Keycloak can't export salted password hashes to an external directory.

Giving Jellyfin realm-wide `manage-users` access on a shared realm lets a compromised media server reset your admin password. Keycloak Sync separates read-only sign-in and inbound sync (works on stock Keycloak with no add-ons) from outbound writes, which require either a dedicated media realm or the optional `keycloak-media-bridge.jar` Guard SPI enforcing media-only rules inside Keycloak itself.

## How it works

1. Sign-in uses Keycloak's Direct Access Grant (`grant_type=password`) on a dedicated `jellyfin-auth` client. The plugin verifies the token signature against Keycloak's JWKS, checks the issuer, `azp`, `sub`, and `jellyfin-user` role, then revokes the Keycloak session right away so TV sign-ins don't leave dangling SSO sessions behind.
2. Linking existing Jellyfin users binds each profile to an immutable Keycloak `sub` UUID instead of matching by username. Watch history, favorites, and paired devices stay intact, and the old local hash in Jellyfin's database is replaced with an unusable hash in the same write.
3. Inbound sync (Keycloak to Jellyfin and Seerr) polls Keycloak admin events every 30 seconds, accepts optional signed webhooks from the Guard SPI, and runs a 15-minute reconciliation task as a safety net. Removing `jellyfin-user` sets `IsDisabled` and ends live playback sessions without deleting device tokens, so TVs resume without signing in again if you restore the role later. Each linked user has a **Sync status** checkbox on the **Users** tab (on by default for regular users, off by default for administrators; an administrator can opt in only while another enabled local backup administrator remains, and administrators are never deleted automatically).
4. Outbound sync (Jellyfin to Keycloak) is off by default. With the optional Guard SPI (or a verified dedicated realm), you can create media users from the dashboard, migrate existing local Jellyfin users one by one or in bulk while preserving their PBKDF2 password hashes, grant `jellyfin-user` and `seerr-user` roles directly from Jellyfin, turn on per-user Jellyfin-to-Keycloak password sync, and opt into deleting media-only accounts from Jellyfin. The instant a user receives any non-media role or group in Keycloak (for example `media-admin` or `camera-users`), both Jellyfin and Keycloak refuse password sync and deletion automatically.
5. Seerr sync follows the `seerr-user` role. When you grant `seerr-user` (or turn on **Grant Seerr access** during user migration), the plugin looks up existing Seerr users by their Jellyfin user ID first, keeps their existing requests and non-zero permissions intact, and imports users who don't have a Seerr account yet. Removing `seerr-user` or Jellyfin access sets Seerr permissions to 0 (or deletes the Seerr user, if you choose that option). Seerr administrators are never modified, and an existing Seerr account is never touched until its user gets `seerr-user` (the dashboard shows **Untouched**): it keeps working exactly as before.
6. Seerr signs in through Jellyfin, so a user always signs in to Seerr with the same password as in Jellyfin. Once linked, that is their **Keycloak password**, for both. The link dialogs say so before you confirm.

## Install

In Jellyfin, open **Dashboard > Plugins > Repositories** and add:

```
https://raw.githubusercontent.com/Franciskid/jellyfin-plugin-keycloak-sync/main/manifest.json
```

Install **Keycloak Sync** from the catalog, restart Jellyfin, and open **Dashboard > Plugins > Keycloak Sync**.

To build from source instead, run `./build.sh` (uses Docker with the .NET 10 SDK) and copy `dist/KeycloakSync/` into `<jellyfin-config>/plugins/KeycloakSync_1.0.0.0/`.

## Setup

The plugin page has two tabs: **Users** (your everyday workspace) and **Settings** (connection, secrets, and collapsed advanced and troubleshooting sections).

1. Open **Settings**, enter your Keycloak URL and realm, and click **Save & test connection**.
2. Expand **Download setup files** to download the generated Partial Import JSON (or `kcadm.sh` script) and import it in Keycloak under **Realm settings > Action > Partial import**. That import creates `jellyfin-auth`, `jellyfin-bridge` (read-only `realm-management` roles only), the `jellyfin-user` and `seerr-user` roles, and the `/jellyfin-managed` group.
3. Paste both client secrets into step 2 (**Client secrets**). Secrets live in `<jellyfin-data>/keycloak-sync/secrets.json` (mode `0600`, zeroed in memory after write) or `JELLYFIN_KEYCLOAK_*` environment variables, never in Jellyfin's plugin XML.
4. Turn on **Save admin events** in Keycloak under **Realm settings > Events > Admin events settings** for 30-second revocation sync (or turn on Guard SPI webhooks for instant sync).
5. Open **Users**. Click **Find matches** or **Link** for people who already have a Keycloak account (you can grant `jellyfin-user` automatically during linking when the Guard SPI is installed), or click **Create in Keycloak** on one row or **Migrate users…** in the toolbar to create Keycloak accounts for existing local Jellyfin users while keeping their current passwords, watch history, and paired devices.
6. Review any planned actions while automatic sync starts in **Preview only** mode (sign-in, linking, and migrations work immediately), then click **Enable automatic sync** when ready.
7. If you need to debug a connection or sign-in rule, expand **Troubleshooting & recovery tools** at the bottom of **Settings** for the health check, per-user dry-run simulator, and end-to-end self-test.

To turn on password migration, direct role grants, account creation, and password sync on a shared realm (such as `homelab`), copy [keycloak-media-bridge.jar](keycloak-spi/README.md) into Keycloak's `providers/` folder and set outbound mode to **Guard SPI**. The plugin detects `/realms/<realm>/media-bridge/health` and its capabilities automatically and turns on signed webhooks.

## Safety rails

- At least one enabled Jellyfin administrator must always stay on local sign-in so a Keycloak outage can't lock you out. Additional administrators can link to Keycloak for sign-in and optionally opt in to **Sync status** (disable/re-enable only) while a local backup administrator remains active. Automatic delete, Seerr sync, password push, and Keycloak deletion remain blocked for all administrators.
- Preview mode (Shadow mode) starts on by default on a fresh install: manual linking, direct role grants, migrations, and Keycloak sign-in work right away, while automatic inbound sync only previews planned actions until you approve Enforce mode. Hard deletion of Jellyfin accounts on Keycloak deletion starts off by default (accounts are only disabled unless you opt in and wait through the 14-day grace period).
- A latching circuit breaker halts enforcement if a cycle would delete more than one user or disable more than 10% of linked users inside the rolling window. Approving a halted batch requires quoting its plan hash.
- Unknown usernames fail locally without calling Keycloak (when JIT is off), paired with per-username and per-IP rate limits so public sign-in attempts can't lock out other Keycloak users via brute-force detection.
- PBKDF2 password hash import works only when creating a new media-only account in `/jellyfin-managed` through the Guard SPI, accepts only `PBKDF2-SHA512`, `PBKDF2-SHA256`, and `PBKDF2` within strict iteration and length bounds, and never logs or echoes hash bytes.
- Deleting a Keycloak account from Jellyfin is opt-in per user: the **Delete in KC** switch only turns on after you type `DELETE IN KEYCLOAK` (the server rejects the switch without that phrase), and Keycloak still refuses unless the account is media-only. Turning on hard deletion of Jellyfin users or Seerr users asks for the same kind of typed confirmation.
- **Delete in KC** reacts to every deletion of that Jellyfin user, whoever makes it: an administrator in the Jellyfin dashboard, or another plugin or script that deletes Jellyfin users (for example a cleanup plugin for inactive accounts). If such a tool runs on your server, leave **Delete in KC** off for the users it may remove.
- Sign-in failures that anyone can trigger (rate-limited attempts, unsigned webhooks) are logged at most once per source per minute, so a flood can't push real history out of the audit log.
- Linking keeps the user's own Jellyfin password hash (Jellyfin never checks it while the account signs in through Keycloak). **Use local** or **Unlink** on one user gives them back that exact password, in Jellyfin and in Seerr; without a stored password (accounts created by the plugin) they get a random one.
- Moving back everyone is one button: **Revert all users to local sign-in** switches linked users back to Jellyfin's default provider, clears pending reset PINs, rotates their local password hashes so stale pre-migration passwords never work again, and suspends inbound sync.

## Known limits

- Browser-redirect OIDC ("Sign in with Keycloak" button) isn't in version 1.0. Accounts that rely on interactive Passkeys or WebAuthn should keep local sign-in or pair via Quick Connect until browser OIDC is added.
- Custom Keycloak required actions that trigger outside browser flows (such as an unguarded post-login enrollment prompt) cause Direct Access Grants to return `Account is not fully set up`. The health check detects this and prints Keycloak's exact error description.
- Outbound mutations on a shared Keycloak realm require the optional `keycloak-media-bridge.jar` Guard SPI. Shared-realm stock `manage-users` writes are refused on purpose.
- In Seerr, stripping permissions to `0` blocks new requests while an existing 30-day session cookie can still browse `/discover`. Turn off `localLogin` and `newPlexLogin` in Seerr; the health check flags both if left on.
- Jellyfin 12's `CreateUserAsync` writes a new user row before returning, so freshly provisioned accounts are disabled with a scrambled hash in the very next write.

## Compatibility

Requires Jellyfin **12.0+** (`targetAbi 12.0.0.0`, .NET 10) and Keycloak **24-26+**. Tested against Jellyfin 12.4.0, Keycloak 26.7.2, and Seerr 3.5.2. Works alongside ShareLinks (reads its guest prefix automatically and excludes temporary guest accounts).

## For developers

Full configuration tables, Guard SPI and webhook wire contracts, secret environment variables, and the emergency SQLite revert procedure live in [docs/reference.md](docs/reference.md). Guard SPI build instructions live in [keycloak-spi/README.md](keycloak-spi/README.md).

Run the test suite and deterministic Release build:

```sh
./build.sh --test
```

## Other Jellyfin plugins

- [ShareLinks for Jellyfin](https://github.com/Franciskid/jellyfin-plugin-sharelinks): temporary expiring guest share links and SyncPlay watch parties for any item in your Jellyfin library, with server-enforced confinement.
- [AI Search for Jellyfin](https://github.com/Franciskid/jellyfin-plugin-ai-search): natural-language and semantic library search with a local vector index for Ollama and OpenAI-compatible APIs.
- [Editor's Choice fork for Jellyfin](https://github.com/Franciskid/jellyfin-editors-choice-plugin): Netflix-style featured home banner slider for Jellyfin 12.1+ with ordered image loading and optional hero poster mode.

## License

Made by [Franciskid](https://github.com/Franciskid). Licensed under [GPL-3.0](LICENSE).
