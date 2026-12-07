using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>
/// Everything the plugin asks of Keycloak beyond tokens. Two implementations: the stock Admin
/// REST API (<see cref="StandardKeycloakAdminClient"/>) and the Tier 2 Guard SPI
/// (<see cref="GuardSpiKeycloakAdminClient"/>), which enforces the media-only policy inside
/// Keycloak. Reads throw <see cref="KeycloakApiException"/> on failure (403 = missing permission);
/// mutations are only reachable through <see cref="KeycloakClientRouter.GetMutatorAsync"/>.
/// </summary>
public interface IKeycloakAdminClient
{
    /// <summary>Gets a short name of the backend (<c>standard</c> or <c>guard-spi</c>).</summary>
    string Mode { get; }

    /// <summary>Gets a value indicating whether Keycloak enforces the media-only policy server-side.</summary>
    bool EnforcesPolicyServerSide { get; }

    /// <summary>Looks one user up by id, classifying 404s.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The lookup.</returns>
    Task<KeycloakUserLookup> LookupUserAsync(string sub, CancellationToken cancellationToken);

    /// <summary>Searches users by username, email or name.</summary>
    /// <param name="query">Search text.</param>
    /// <param name="exact">Exact username match only.</param>
    /// <param name="max">Maximum results.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Users.</returns>
    Task<IReadOnlyList<KeycloakUser>> SearchUsersAsync(string query, bool exact, int max, CancellationToken cancellationToken);

    /// <summary>Finds a top-level group by exact name.</summary>
    /// <param name="name">Group name.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The group or null.</returns>
    Task<KeycloakGroup?> FindGroupAsync(string name, CancellationToken cancellationToken);

    /// <summary>Lists members of a group (direct members only).</summary>
    /// <param name="groupId">Group id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Members.</returns>
    Task<IReadOnlyList<KeycloakUser>> GetGroupMembersAsync(string groupId, CancellationToken cancellationToken);

    /// <summary>Lists the groups (including subgroups, with full paths) a user is a direct member of.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Groups.</returns>
    Task<IReadOnlyList<KeycloakGroup>> GetUserGroupsAsync(string sub, CancellationToken cancellationToken);

    /// <summary>Gets a user's effective (composite-expanded, group-inherited) realm roles.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Roles.</returns>
    Task<IReadOnlyList<KeycloakRole>> GetEffectiveRealmRolesAsync(string sub, CancellationToken cancellationToken);

    /// <summary>Gets a user's effective roles of one client.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="clientUuid">The client's internal UUID.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Roles.</returns>
    Task<IReadOnlyList<KeycloakRole>> GetEffectiveClientRolesAsync(string sub, string clientUuid, CancellationToken cancellationToken);

    /// <summary>Lists every client of the realm.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Clients.</returns>
    Task<IReadOnlyList<KeycloakClient>> ListClientsAsync(CancellationToken cancellationToken);

    /// <summary>Gets a realm role by name, or null when it does not exist (needs <c>view-realm</c>).</summary>
    /// <param name="name">Role name.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The role.</returns>
    Task<KeycloakRole?> GetRealmRoleAsync(string name, CancellationToken cancellationToken);

    /// <summary>Gets the direct composites of a role (needs <c>view-realm</c>).</summary>
    /// <param name="roleId">Role id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Composite children.</returns>
    Task<IReadOnlyList<KeycloakRole>> GetRoleCompositesAsync(string roleId, CancellationToken cancellationToken);

    /// <summary>Gets the realm settings (needs <c>view-realm</c>).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The realm.</returns>
    Task<KeycloakRealm> GetRealmAsync(CancellationToken cancellationToken);

    /// <summary>Lists required-action providers (needs <c>view-realm</c>).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Required actions.</returns>
    Task<IReadOnlyList<KeycloakRequiredAction>> GetRequiredActionsAsync(CancellationToken cancellationToken);

    /// <summary>Reads one page of Admin Events, oldest first.</summary>
    /// <param name="dateFromEpochMs">Inclusive lower bound (epoch ms).</param>
    /// <param name="first">Offset.</param>
    /// <param name="max">Page size.</param>
    /// <param name="resourceTypes">Resource types.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Events.</returns>
    Task<IReadOnlyList<KeycloakAdminEvent>> GetAdminEventsAsync(long dateFromEpochMs, int first, int max, IReadOnlyList<string> resourceTypes, CancellationToken cancellationToken);

    /// <summary>
    /// Creates a media-only user (in the managed group, with the given realm roles). The stock backend
    /// stages it disabled and password-less until roles, group and the eligibility audit succeed, and
    /// deletes it again when any later step fails.
    /// </summary>
    /// <param name="request">The user.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The new id and password setup outcome.</returns>
    Task<KeycloakCreateResult> CreateMediaUserAsync(CreateKeycloakUserRequest request, CancellationToken cancellationToken);

    /// <summary>Sets a non-temporary password.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="password">The password.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    Task SetPasswordAsync(string sub, string password, CancellationToken cancellationToken);

    /// <summary>Deletes a user.</summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    Task DeleteUserAsync(string sub, CancellationToken cancellationToken);

    /// <summary>
    /// Grants and/or revokes explicitly allowlisted media roles (such as <c>jellyfin-user</c> or
    /// <c>seerr-user</c>) on a Keycloak user. Only supported by the Guard SPI, which enforces the
    /// allowlist server-side and never touches non-media roles.
    /// </summary>
    /// <param name="sub">The Keycloak id.</param>
    /// <param name="grant">Media role names to grant.</param>
    /// <param name="revoke">Media role names to revoke.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The updated Guard SPI user verdict.</returns>
    Task<GuardSpiVerdict> UpdateMediaRolesAsync(string sub, IReadOnlyList<string> grant, IReadOnlyList<string> revoke, CancellationToken cancellationToken);
}
