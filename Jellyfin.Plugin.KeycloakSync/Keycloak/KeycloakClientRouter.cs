using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>Which backend outbound mutations go to, and why.</summary>
public sealed class MutatorResolution
{
    /// <summary>Gets or sets the client, or null when outbound mutations are not allowed.</summary>
    public IKeycloakAdminClient? Client { get; set; }

    /// <summary>Gets or sets the explanation.</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary>Gets a value indicating whether mutations are possible.</summary>
    public bool Available => Client is not null;

    /// <summary>Gets a value indicating whether Keycloak enforces the media-only policy server-side.</summary>
    public bool ServerSideEnforced => Client?.EnforcesPolicyServerSide == true;

    /// <summary>Gets or sets optional feature capabilities advertised by the backend (Guard SPI).</summary>
    public IReadOnlyList<string> Capabilities { get; set; } = Array.Empty<string>();

    /// <summary>Returns whether the active backend advertises <paramref name="capability"/>.</summary>
    /// <param name="capability">The capability name.</param>
    /// <returns>True when supported.</returns>
    public bool HasCapability(string capability) => Capabilities.Contains(capability, StringComparer.Ordinal);
}

/// <summary>Summary of the bridge's mode and permissions, for the health check.</summary>
public sealed class BridgeModeReport
{
    /// <summary>Gets or sets the label: <c>Tier 2 Guard SPI</c>, <c>Tier 1 Read-Only</c> or <c>Tier 1 Manage-Users ⚠️</c>.</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the Guard SPI answered its health probe.</summary>
    public bool GuardSpiDetected { get; set; }

    /// <summary>Gets or sets the Guard SPI health document.</summary>
    public GuardSpiHealth? GuardSpiHealth { get; set; }

    /// <summary>Gets or sets the full Guard SPI probe result.</summary>
    public GuardSpiProbeResult? GuardSpiProbe { get; set; }

    /// <summary>Gets or sets the <c>realm-management</c> roles in the bridge token.</summary>
    public IReadOnlyList<string> RealmManagementRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets required read roles that are missing.</summary>
    public IReadOnlyList<string> MissingReadRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets dangerous roles the bridge holds.</summary>
    public IReadOnlyList<string> DangerousRoles { get; set; } = Array.Empty<string>();

    /// <summary>Gets or sets a value indicating whether the optional <c>view-realm</c> role is present.</summary>
    public bool HasViewRealm { get; set; }
}

/// <summary>
/// Chooses the backend for each call: reads go to the stock Admin API when the bridge has the
/// read-only roles, otherwise to the Guard SPI; mutations only go anywhere when the configured
/// <see cref="OutboundMutationMode"/> provides a VERIFIED server-side boundary: a healthy, matching
/// Guard SPI (Tier 2), or a dedicated realm the plugin has verified holds only managed-group users.
/// Shared-realm stock writes (<see cref="OutboundMutationMode.FineGrainedV2"/>,
/// <see cref="OutboundMutationMode.ManageUsersInterlockOnly"/>) are refused: the plugin cannot read an
/// FGAP v2 scope back, and an acknowledgement checkbox must never unlock unrestricted
/// <c>manage-users</c> writes. Outbound mutations on a shared realm require the Tier 2 Guard SPI.
/// </summary>
public sealed class KeycloakClientRouter
{
    /// <summary>The read-only realm-management roles Milestone 1 needs.</summary>
    public static readonly IReadOnlyList<string> RequiredReadRoles = new[] { "view-users", "query-users", "query-groups", "query-clients", "view-clients", "view-events" };

    /// <summary>Roles that give the bridge write power over the realm.</summary>
    public static readonly IReadOnlyList<string> DangerousRealmManagementRoles = new[]
    {
        "realm-admin", "manage-users", "manage-realm", "manage-clients", "manage-events", "manage-authorization",
        "manage-identity-providers", "impersonation", "create-client"
    };

    private static readonly TimeSpan ProbeLifetime = TimeSpan.FromMinutes(5);

    private readonly StandardKeycloakAdminClient _standard;
    private readonly GuardSpiKeycloakAdminClient _guard;
    private readonly KeycloakTokenService _tokens;
    private readonly TimeProvider _time;
    private readonly ILogger<KeycloakClientRouter> _logger;
    private readonly object _sync = new();
    private GuardSpiProbeResult? _guardProbe;
    private DateTimeOffset _guardProbedAt = DateTimeOffset.MinValue;

    /// <summary>Initializes a new instance of the <see cref="KeycloakClientRouter"/> class.</summary>
    /// <param name="standard">Stock Admin API client.</param>
    /// <param name="guard">Guard SPI client.</param>
    /// <param name="tokens">Token service.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public KeycloakClientRouter(StandardKeycloakAdminClient standard, GuardSpiKeycloakAdminClient guard, KeycloakTokenService tokens, TimeProvider time, ILogger<KeycloakClientRouter> logger)
    {
        _standard = standard;
        _guard = guard;
        _tokens = tokens;
        _time = time;
        _logger = logger;
    }

    /// <summary>Gets the stock Admin API client.</summary>
    public StandardKeycloakAdminClient Standard => _standard;

    /// <summary>Gets the Guard SPI client.</summary>
    public GuardSpiKeycloakAdminClient GuardSpi => _guard;

    /// <summary>Forgets the cached Guard SPI probe.</summary>
    public void Invalidate()
    {
        lock (_sync)
        {
            _guardProbe = null;
            _guardProbedAt = DateTimeOffset.MinValue;
        }
    }

    /// <summary>Probes the Guard SPI via <c>GET /realms/{realm}/media-bridge/health</c> (cached 5 minutes).</summary>
    /// <param name="forceProbe">Bypass the cache.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The probe result.</returns>
    public async Task<GuardSpiProbeResult> DetectGuardSpiAsync(bool forceProbe, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            if (!forceProbe && _guardProbe is not null && _time.GetUtcNow() - _guardProbedAt < ProbeLifetime)
            {
                return _guardProbe;
            }
        }

        var probe = await _guard.ProbeHealthAsync(cancellationToken).ConfigureAwait(false);
        lock (_sync)
        {
            _guardProbe = probe;
            _guardProbedAt = _time.GetUtcNow();
        }

        if (probe.Status == GuardSpiProbeStatus.Healthy && probe.PolicyMismatches.Count > 0)
        {
            _logger.LogWarning("KeycloakSync: Guard SPI policy does not match the plugin configuration: {Mismatches}", string.Join("; ", probe.PolicyMismatches));
        }

        return probe;
    }

    /// <summary>Whether the bridge token holds any of the given <c>realm-management</c> roles.</summary>
    /// <param name="roles">Roles.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>True when one is held.</returns>
    public async Task<bool> BridgeHasAnyRealmManagementRoleAsync(IReadOnlyList<string> roles, CancellationToken cancellationToken)
    {
        var token = await _tokens.GetBridgeTokenInfoAsync(false, cancellationToken).ConfigureAwait(false);
        return roles.Any(r => token.RealmManagementRoles.Contains(r, StringComparer.Ordinal));
    }

    /// <summary>Gets the bridge service account's own Keycloak user id (<c>sub</c>) from its token, when present.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The <c>sub</c> claim, or null.</returns>
    public async Task<string?> GetBridgeSubjectAsync(CancellationToken cancellationToken)
        => (await _tokens.GetBridgeTokenInfoAsync(false, cancellationToken).ConfigureAwait(false)).Subject;

    /// <summary>Gets the client for reads.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The reader.</returns>
    public async Task<IKeycloakAdminClient> GetReaderAsync(CancellationToken cancellationToken)
    {
        try
        {
            var token = await _tokens.GetBridgeTokenInfoAsync(false, cancellationToken).ConfigureAwait(false);
            if (token.RealmManagementRoles.Contains("view-users", StringComparer.Ordinal) || token.RealmManagementRoles.Contains("realm-admin", StringComparer.Ordinal))
            {
                return _standard;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "KeycloakSync: could not inspect the bridge token while choosing a reader.");
            return _standard;
        }

        var probe = await DetectGuardSpiAsync(false, cancellationToken).ConfigureAwait(false);
        return probe.CanRouteReads ? _guard : _standard;
    }

    /// <summary>Gets the client for outbound mutations, honouring <see cref="PluginConfiguration.OutboundMode"/>. Fails closed on any unverified mode.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The resolution.</returns>
    public async Task<MutatorResolution> GetMutatorAsync(CancellationToken cancellationToken)
    {
        var config = Plugin.Config;
        switch (config.OutboundMode)
        {
            case OutboundMutationMode.GuardSpi:
            {
                var probe = await DetectGuardSpiAsync(false, cancellationToken).ConfigureAwait(false);
                if (probe.CanRouteWrites)
                {
                    return new MutatorResolution
                    {
                        Client = _guard,
                        Reason = "Tier 2 Guard SPI enforces the media-only policy inside Keycloak.",
                        Capabilities = probe.Health?.Capabilities ?? Array.Empty<string>()
                    };
                }

                return new MutatorResolution
                {
                    Reason = probe.Status == GuardSpiProbeStatus.Healthy
                        ? "Guard SPI policy does not match the plugin configuration: " + string.Join("; ", probe.PolicyMismatches)
                        : $"Outbound mode is Guard SPI but the SPI is {probe.Status}: {probe.Detail}"
                };
            }

            case OutboundMutationMode.DedicatedRealm:
            {
                if (string.Equals(config.Realm?.Trim(), "master", StringComparison.OrdinalIgnoreCase))
                {
                    return new MutatorResolution { Reason = "The master realm is never a dedicated media realm." };
                }

                // The acknowledgement alone never unlocks writes: the realm must be verified non-shared.
                var verification = await VerifyDedicatedRealmAsync(config, cancellationToken).ConfigureAwait(false);
                return verification is null
                    ? new MutatorResolution { Client = _standard, Reason = "Dedicated media realm (verified: every realm user is in the managed group)." }
                    : new MutatorResolution { Reason = "Dedicated-realm mode is not verified (" + verification + "); outbound mutations stay off. On a shared realm use the Tier 2 Guard SPI." };
            }

            case OutboundMutationMode.FineGrainedV2:
                // The plugin cannot read back an FGAP v2 permission scope, so it cannot prove the boundary.
                return new MutatorResolution { Reason = SharedRealmRefusal("FGAP v2 scoping cannot be verified by the plugin") };
            case OutboundMutationMode.ManageUsersInterlockOnly:
                return new MutatorResolution { Reason = SharedRealmRefusal("manage-users on a shared realm is an unrestricted write credential") };
            default:
                return new MutatorResolution { Reason = "Read-only mode: outbound mutations are disabled." };
        }
    }

    /// <summary>The refusal shown for unverifiable shared-realm stock writes.</summary>
    /// <param name="why">Why this mode cannot be verified.</param>
    /// <returns>The reason.</returns>
    internal static string SharedRealmRefusal(string why)
        => why + "; outbound mutations on a shared realm require the Tier 2 Guard SPI (OutboundMode = GuardSpi). The interlock acknowledgement no longer unlocks stock writes.";

    /// <summary>
    /// Checks that every (human) user of the realm is a member of the managed group. Keycloak's
    /// <c>/users/count</c> already excludes service accounts, so they are not subtracted again. Returns
    /// null when verified, else why not.
    /// </summary>
    /// <param name="config">Configuration.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Null or a reason.</returns>
    private async Task<string?> VerifyDedicatedRealmAsync(PluginConfiguration config, CancellationToken cancellationToken)
    {
        try
        {
            var total = await _standard.GetUserCountAsync(cancellationToken).ConfigureAwait(false);
            var group = await _standard.FindGroupAsync(config.ManagedGroupName, cancellationToken).ConfigureAwait(false);
            if (group is null)
            {
                return "managed group not found";
            }

            var members = await _standard.GetGroupMembersAsync(group.Id, cancellationToken).ConfigureAwait(false);
            if (total <= 0)
            {
                return "the realm user count is 0 (cannot verify)";
            }

            var humanMembers = members.Count(m => string.IsNullOrEmpty(m.ServiceAccountClientId));
            return humanMembers == total ? null : $"{total} users in the realm but {humanMembers} in the managed group";
        }
        catch (Exception ex) when (ex is KeycloakApiException or System.Net.Http.HttpRequestException or Security.OidcConfigurationException)
        {
            return "verification failed: " + ex.Message;
        }
    }

    /// <summary>Summarizes mode and permissions (health check).</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The report.</returns>
    public async Task<BridgeModeReport> DescribeModeAsync(CancellationToken cancellationToken)
    {
        var token = await _tokens.GetBridgeTokenInfoAsync(true, cancellationToken).ConfigureAwait(false);
        var probe = await DetectGuardSpiAsync(true, cancellationToken).ConfigureAwait(false);
        var roles = token.RealmManagementRoles;
        var isRealmAdmin = roles.Contains("realm-admin", StringComparer.Ordinal);
        var dangerous = DangerousRealmManagementRoles.Where(r => roles.Contains(r, StringComparer.Ordinal)).ToList();
        var missing = isRealmAdmin ? new List<string>() : RequiredReadRoles.Where(r => !roles.Contains(r, StringComparer.Ordinal)).ToList();

        string label;
        if (dangerous.Contains("manage-users") || isRealmAdmin)
        {
            label = "Tier 1 Manage-Users ⚠️";
        }
        else if (probe.CanRouteWrites)
        {
            label = "Tier 2 Guard SPI";
        }
        else if (probe.Detected)
        {
            label = $"Tier 2 Guard SPI ({probe.Status}) ⚠️";
        }
        else
        {
            label = "Tier 1 Read-Only";
        }

        return new BridgeModeReport
        {
            Label = label,
            GuardSpiDetected = probe.Detected,
            GuardSpiHealth = probe.Health,
            GuardSpiProbe = probe,
            RealmManagementRoles = roles,
            MissingReadRoles = missing,
            DangerousRoles = dangerous,
            HasViewRealm = isRealmAdmin || roles.Contains("view-realm", StringComparer.Ordinal)
        };
    }
}
