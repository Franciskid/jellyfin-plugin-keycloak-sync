using System;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Security;
using MediaBrowser.Model.Plugins;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Lifecycle;

/// <summary>
/// Drops every cached endpoint, token, key, mode probe and role baseline when an administrator saves
/// the plugin configuration, so a changed URL, realm or client id never keeps using stale state.
/// </summary>
public sealed class ConfigurationChangeWatcher : IHostedService
{
    private readonly OidcDiscoveryService _discovery;
    private readonly KeycloakTokenService _tokens;
    private readonly JwksJwtValidator _validator;
    private readonly KeycloakClientRouter _router;
    private readonly MutationGuardEvaluator _guard;
    private readonly ILogger<ConfigurationChangeWatcher> _logger;

    /// <summary>Initializes a new instance of the <see cref="ConfigurationChangeWatcher"/> class.</summary>
    /// <param name="discovery">Discovery.</param>
    /// <param name="tokens">Tokens.</param>
    /// <param name="validator">JWT validator.</param>
    /// <param name="router">Backend router.</param>
    /// <param name="guard">Media-only evaluator.</param>
    /// <param name="logger">Logger.</param>
    public ConfigurationChangeWatcher(OidcDiscoveryService discovery, KeycloakTokenService tokens, JwksJwtValidator validator, KeycloakClientRouter router, MutationGuardEvaluator guard, ILogger<ConfigurationChangeWatcher> logger)
    {
        _discovery = discovery;
        _tokens = tokens;
        _validator = validator;
        _router = router;
        _guard = guard;
        _logger = logger;
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Plugin.Instance is { } plugin)
        {
            plugin.ConfigurationChanged += OnConfigurationChanged;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken)
    {
        if (Plugin.Instance is { } plugin)
        {
            plugin.ConfigurationChanged -= OnConfigurationChanged;
        }

        return Task.CompletedTask;
    }

    private void OnConfigurationChanged(object? sender, BasePluginConfiguration e)
    {
        _discovery.Invalidate();
        _tokens.Invalidate();
        _validator.Invalidate();
        _router.Invalidate();
        _router.Standard.InvalidateClientCache();
        _guard.InvalidateBaseline();
        _logger.LogInformation("KeycloakSync: configuration saved; cached Keycloak state cleared.");
    }
}
