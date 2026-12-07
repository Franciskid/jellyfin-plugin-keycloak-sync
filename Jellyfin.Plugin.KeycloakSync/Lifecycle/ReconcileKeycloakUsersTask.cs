using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using MediaBrowser.Model.Tasks;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>
/// The 15-minute full reconcile. Deliberately NOT registered in
/// <see cref="PluginServiceRegistrator"/>: Jellyfin discovers <see cref="IScheduledTask"/>
/// implementations by reflection, so a DI registration would create a duplicate task.
/// </summary>
public sealed class ReconcileKeycloakUsersTask : IScheduledTask
{
    private readonly InboundSyncService _sync;
    private readonly ILogger<ReconcileKeycloakUsersTask> _logger;

    /// <summary>Initializes a new instance of the <see cref="ReconcileKeycloakUsersTask"/> class.</summary>
    /// <param name="sync">Inbound sync.</param>
    /// <param name="logger">Logger.</param>
    public ReconcileKeycloakUsersTask(InboundSyncService sync, ILogger<ReconcileKeycloakUsersTask> logger)
    {
        _sync = sync;
        _logger = logger;
    }

    /// <inheritdoc />
    public string Name => "Reconcile Keycloak users";

    /// <inheritdoc />
    public string Key => "KeycloakSyncReconcile";

    /// <inheritdoc />
    public string Description => "Compares every Keycloak-linked Jellyfin user with Keycloak and applies (or, in Shadow Mode, previews) disables, deletions and Seerr access.";

    /// <inheritdoc />
    public string Category => "Keycloak Sync";

    /// <inheritdoc />
    public async Task ExecuteAsync(IProgress<double> progress, CancellationToken cancellationToken)
    {
        progress?.Report(0);
        var result = await _sync.ReconcileAllAsync("scheduled", cancellationToken).ConfigureAwait(false);
        _logger.LogInformation(
            "KeycloakSync: reconcile examined {Count} users, planned {Planned} actions, applied {Applied}, {Errors} errors (shadow: {Shadow}, breaker: {Breaker}).",
            result.UsersExamined,
            result.Planned.Count,
            result.Applied.Count,
            result.Errors.Count,
            result.Shadow,
            result.BreakerTripped);
        progress?.Report(100);
    }

    /// <inheritdoc />
    public IEnumerable<TaskTriggerInfo> GetDefaultTriggers()
    {
        yield return new TaskTriggerInfo
        {
            Type = TaskTriggerInfoType.IntervalTrigger,
            IntervalTicks = TimeSpan.FromMinutes(15).Ticks
        };
    }
}
