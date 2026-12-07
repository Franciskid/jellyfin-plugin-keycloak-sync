using System;
using System.Net.Http;
using Jellyfin.Data.Events.Users;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Diagnostics;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Events;
using MediaBrowser.Controller.Plugins;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Jellyfin.Plugin.KeycloakSync;

/// <summary>
/// Registers the plugin's services. Every stateful service is ONE singleton; interface registrations
/// forward to the concrete singleton so the auth provider, the event consumer and the controllers
/// share the same instance (and the same caches and locks).
/// <see cref="ReconcileKeycloakUsersTask"/> is deliberately NOT registered: Jellyfin discovers
/// <c>IScheduledTask</c> implementations by reflection, and registering it too would run it twice.
/// </summary>
public class PluginServiceRegistrator : IPluginServiceRegistrator
{
    /// <inheritdoc />
    public void RegisterServices(IServiceCollection serviceCollection, IServerApplicationHost applicationHost)
    {
        _ = applicationHost;

        serviceCollection.TryAddSingleton(TimeProvider.System);
        serviceCollection.AddHttpContextAccessor();

        // One named client for Keycloak and Seerr. Redirects are never followed (a redirect on an
        // admin or token endpoint is a misconfiguration, not something to chase with a bearer token).
        serviceCollection.AddHttpClient(HttpHelpers.ClientName, client => client.Timeout = TimeSpan.FromMinutes(2))
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(5)
            });

        // Storage.
        serviceCollection.AddSingleton(sp => new KeycloakSyncPaths(sp.GetRequiredService<IApplicationPaths>()));
        serviceCollection.AddSingleton<SecretStore>();
        serviceCollection.AddSingleton<LinkStore>();
        serviceCollection.AddSingleton<SyncStateStore>();
        serviceCollection.AddSingleton<AuditLogStore>();
        serviceCollection.AddSingleton<SyncSuppressionRegistry>();
        serviceCollection.AddSingleton<BackgroundWorkQueue>();
        serviceCollection.AddSingleton<PerUserLockRegistry>();

        // Security and Keycloak access.
        serviceCollection.AddSingleton<OidcDiscoveryService>();
        serviceCollection.AddSingleton<IJwksSource>(sp => sp.GetRequiredService<OidcDiscoveryService>());
        serviceCollection.AddSingleton<JwksJwtValidator>();
        serviceCollection.AddSingleton<AuthRateLimiter>();
        serviceCollection.AddSingleton<WebhookSignatureVerifier>();
        serviceCollection.AddSingleton<KeycloakTokenService>();
        serviceCollection.AddSingleton<StandardKeycloakAdminClient>();
        serviceCollection.AddSingleton<GuardSpiKeycloakAdminClient>();
        serviceCollection.AddSingleton<KeycloakClientRouter>();
        serviceCollection.AddSingleton<MutationGuardEvaluator>();
        serviceCollection.AddSingleton<SeerrSyncClient>();

        // Lifecycle.
        serviceCollection.AddSingleton<UserMutationService>();
        serviceCollection.AddSingleton<MediaUserProvisioningService>();
        serviceCollection.AddSingleton<InboundSyncService>();

        // Diagnostics.
        serviceCollection.AddSingleton<HealthCheckService>();
        serviceCollection.AddSingleton<DryRunSimulatorService>();
        serviceCollection.AddSingleton<SmokeTestService>();

        // Jellyfin extension points (forwarding to the single concrete instance).
        serviceCollection.AddSingleton<KeycloakAuthenticationProvider>();
        serviceCollection.AddSingleton<IAuthenticationProvider>(sp => sp.GetRequiredService<KeycloakAuthenticationProvider>());
        serviceCollection.AddSingleton<KeycloakPasswordResetProvider>();
        serviceCollection.AddSingleton<IPasswordResetProvider>(sp => sp.GetRequiredService<KeycloakPasswordResetProvider>());
        serviceCollection.AddSingleton<JellyfinUserEventConsumer>();
        serviceCollection.AddSingleton<IEventConsumer<UserCreatedEventArgs>>(sp => sp.GetRequiredService<JellyfinUserEventConsumer>());
        serviceCollection.AddSingleton<IEventConsumer<UserDeletedEventArgs>>(sp => sp.GetRequiredService<JellyfinUserEventConsumer>());

        // Background loops.
        serviceCollection.AddHostedService<BackgroundWorkHostedService>();
        serviceCollection.AddHostedService<AdminEventsPollingHostedService>();
        serviceCollection.AddHostedService<ConfigurationChangeWatcher>();
    }
}
