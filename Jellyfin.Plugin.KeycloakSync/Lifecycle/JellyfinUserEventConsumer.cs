using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Jellyfin.Data;
using Jellyfin.Data.Events.Users;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Events;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>
/// Reacts to Jellyfin's own user create/delete events. Registered as ONE concrete singleton with
/// forwarding registrations for both <see cref="IEventConsumer{T}"/> interfaces.
/// <list type="bullet">
/// <item>Create (opt-in, off by default): mirrors the user into Keycloak. ShareLinks guests are excluded by
/// their prefix, read live from <c>Jellyfin.Plugin.ShareLinks.xml</c> (at create time they still have
/// the default provider), and hidden users are excluded too.</item>
/// <item>Delete: drops the link; deletes the Keycloak user only with the per-user flag and a passing
/// media-only audit.</item>
/// </list>
/// Jellyfin's event manager swallows consumer exceptions, so work runs on the background queue and
/// failures go to the audit log and a persistent dashboard banner.
/// </summary>
public sealed class JellyfinUserEventConsumer : IEventConsumer<UserCreatedEventArgs>, IEventConsumer<UserDeletedEventArgs>
{
    /// <summary>ShareLinks' default guest prefix.</summary>
    public const string DefaultShareLinksPrefix = "share-";

    private readonly IServiceProvider _services;
    private readonly KeycloakSyncPaths _paths;
    private readonly LinkStore _links;
    private readonly SyncSuppressionRegistry _suppression;
    private readonly BackgroundWorkQueue _queue;
    private readonly SyncStateStore _state;
    private readonly AuditLogStore _audit;
    private readonly ILogger<JellyfinUserEventConsumer> _logger;

    /// <summary>Initializes a new instance of the <see cref="JellyfinUserEventConsumer"/> class.</summary>
    /// <param name="services">Service provider (provisioning is resolved lazily).</param>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="links">Links.</param>
    /// <param name="suppression">Echo suppression.</param>
    /// <param name="queue">Background queue.</param>
    /// <param name="state">Sync state (alerts).</param>
    /// <param name="audit">Audit log.</param>
    /// <param name="logger">Logger.</param>
    public JellyfinUserEventConsumer(
        IServiceProvider services,
        KeycloakSyncPaths paths,
        LinkStore links,
        SyncSuppressionRegistry suppression,
        BackgroundWorkQueue queue,
        SyncStateStore state,
        AuditLogStore audit,
        ILogger<JellyfinUserEventConsumer> logger)
    {
        _services = services;
        _paths = paths;
        _links = links;
        _suppression = suppression;
        _queue = queue;
        _state = state;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>Reads ShareLinks' <c>GuestUsernamePrefix</c> from its configuration file.</summary>
    /// <param name="pluginConfigurationsPath">Jellyfin's plugin configuration folder.</param>
    /// <returns>The prefix (default <c>share-</c>).</returns>
    public static string ReadShareLinksPrefix(string pluginConfigurationsPath)
    {
        try
        {
            var file = Path.Combine(pluginConfigurationsPath, "Jellyfin.Plugin.ShareLinks.xml");
            if (!File.Exists(file))
            {
                return DefaultShareLinksPrefix;
            }

            var doc = new XmlDocument { XmlResolver = null };
            using (var reader = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            {
                doc.Load(reader);
            }

            var value = doc.DocumentElement?.SelectSingleNode("GuestUsernamePrefix")?.InnerText;
            return string.IsNullOrWhiteSpace(value) ? DefaultShareLinksPrefix : value.Trim();
        }
        catch (Exception ex) when (ex is IOException or XmlException or UnauthorizedAccessException)
        {
            return DefaultShareLinksPrefix;
        }
    }

    /// <summary>Whether the native hooks must ignore a user.</summary>
    /// <param name="user">The user.</param>
    /// <param name="pluginConfigurationsPath">Jellyfin's plugin configuration folder.</param>
    /// <returns>Whether excluded.</returns>
    public static bool IsExcluded(User user, string pluginConfigurationsPath)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.HasPermission(PermissionKind.IsHidden) || user.HasPermission(PermissionKind.IsAdministrator))
        {
            return true;
        }

        var prefixes = new[] { ReadShareLinksPrefix(pluginConfigurationsPath) }
            .Concat(Plugin.Config.ExcludedUsernamePrefixes ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p));
        return prefixes.Any(p => user.Username.StartsWith(p.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    /// <inheritdoc />
    public Task OnEvent(UserCreatedEventArgs eventArgs)
    {
        var user = eventArgs?.Argument;
        if (user is null || !Plugin.Config.EnableNativeCreateHook)
        {
            return Task.CompletedTask;
        }

        if (_suppression.IsJellyfinCreateSuppressed(user.Id, user.Username) || IsExcluded(user, _paths.PluginConfigurationsPath))
        {
            return Task.CompletedTask;
        }

        var userId = user.Id;
        var username = user.Username;
        var queued = _queue.TryEnqueue("native-create", async ct =>
        {
            try
            {
                await _services.GetRequiredService<MediaUserProvisioningService>().ProvisionFromNativeCreateAsync(userId, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                await ReportAsync("Native create hook failed for '" + username + "': " + ex.Message, userId, username, ct).ConfigureAwait(false);
            }
        });
        if (!queued)
        {
            _audit.Write("hook.error", "Background queue full; the native create hook did not run for '" + username + "'. Link the user manually.", "critical", userId, username);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task OnEvent(UserDeletedEventArgs eventArgs)
    {
        var user = eventArgs?.Argument;
        if (user is null || _suppression.IsJellyfinDeleteSuppressed(user.Id, user.Username))
        {
            return Task.CompletedTask;
        }

        var link = _links.GetByJellyfinUserId(user.Id);
        if (link is null)
        {
            return Task.CompletedTask;
        }

        var userId = user.Id;
        var username = user.Username;
        if (user.HasPermission(PermissionKind.IsAdministrator))
        {
            // Administrators are never linked; a link on one is an anomaly and never cascades to Keycloak.
            _audit.Write("kc.delete_refused", "A deleted Jellyfin administrator had a link; the Keycloak user is never deleted for an administrator.", "critical", userId, username, link.KeycloakSub);
            _queue.TryEnqueue("native-delete-admin", ct => _links.RemoveAsync(userId, ct));
            return Task.CompletedTask;
        }

        var queued = _queue.TryEnqueue("native-delete", async ct =>
        {
            try
            {
                var removed = await _links.RemoveAsync(userId, ct).ConfigureAwait(false);
                if (removed is null)
                {
                    return;
                }

                _audit.Write("user.deleted_in_jellyfin", "Jellyfin user deleted by an administrator; link removed.", "warning", userId, username, removed.KeycloakSub);
                await _services.GetRequiredService<MediaUserProvisioningService>().DeleteKeycloakUserAsync(removed, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                await ReportAsync("Handling the deletion of '" + username + "' failed: " + ex.Message, userId, username, ct).ConfigureAwait(false);
            }
        });
        if (!queued)
        {
            _audit.Write("hook.error", "Background queue full; the deletion of '" + username + "' was not mirrored (link kept; the next reconcile removes it).", "critical", userId, username, link.KeycloakSub);
        }

        return Task.CompletedTask;
    }

    private async Task ReportAsync(string message, Guid userId, string username, CancellationToken cancellationToken)
    {
        _logger.LogError("KeycloakSync: {Message}", message);
        _audit.Write("hook.error", message, "critical", userId, username);
        try
        {
            await _state.RaiseAlertAsync("critical", message, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "KeycloakSync: could not raise the dashboard alert.");
        }
    }
}
