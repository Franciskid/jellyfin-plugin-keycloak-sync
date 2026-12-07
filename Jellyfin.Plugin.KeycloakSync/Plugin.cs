using System;
using System.Collections.Generic;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Plugins;
using MediaBrowser.Model.Plugins;
using MediaBrowser.Model.Serialization;

namespace Jellyfin.Plugin.KeycloakSync;

/// <summary>
/// Keycloak Sync plugin: authenticates Jellyfin users against Keycloak and keeps
/// Jellyfin (and optionally Seerr) in step with Keycloak.
/// </summary>
public class Plugin : BasePlugin<PluginConfiguration>, IHasWebPages
{
    /// <summary>The plugin id, also used by the dashboard page.</summary>
    public const string PluginId = "969647d3-d729-49cb-910a-2d2918bf6238";

    /// <summary>Initializes a new instance of the <see cref="Plugin"/> class.</summary>
    /// <param name="applicationPaths">Jellyfin application paths.</param>
    /// <param name="xmlSerializer">Jellyfin XML serializer.</param>
    public Plugin(IApplicationPaths applicationPaths, IXmlSerializer xmlSerializer)
        : base(applicationPaths, xmlSerializer)
    {
        Instance = this;
    }

    /// <summary>Gets the current plugin instance.</summary>
    public static Plugin? Instance { get; private set; }

    /// <summary>Gets the plugin version string.</summary>
    internal static string PluginVersion { get; } =
        typeof(Plugin).Assembly.GetName().Version?.ToString() ?? "0";

    /// <inheritdoc />
    public override string Name => "Keycloak Sync";

    /// <inheritdoc />
    public override string Description =>
        "Sign in with Keycloak accounts on every Jellyfin client, with safe Keycloak to Jellyfin and Seerr sync.";

    /// <inheritdoc />
    public override Guid Id => Guid.Parse(PluginId);

    /// <summary>
    /// Gets the active configuration, or defaults when the plugin instance is not created yet
    /// (unit tests, very early startup).
    /// </summary>
    internal static PluginConfiguration Config => Instance?.Configuration ?? new PluginConfiguration();

    /// <inheritdoc />
    public IEnumerable<PluginPageInfo> GetPages() => new[]
    {
        new PluginPageInfo
        {
            Name = "KeycloakSync",
            DisplayName = "Keycloak Sync",
            EmbeddedResourcePath = GetType().Namespace + ".Web.configPage.html"
        },
        new PluginPageInfo
        {
            Name = "keycloak-sync-config.js",
            EmbeddedResourcePath = GetType().Namespace + ".Web.keycloak-sync-config.js"
        }
    };

    /// <summary>Persists a configuration change made by the plugin itself (e.g. switching to Enforce).</summary>
    /// <param name="mutate">The change to apply.</param>
    internal void MutateConfiguration(Action<PluginConfiguration> mutate)
    {
        ArgumentNullException.ThrowIfNull(mutate);
        mutate(Configuration);
        SaveConfiguration();
    }
}
