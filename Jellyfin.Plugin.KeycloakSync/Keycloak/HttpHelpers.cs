using System;
using System.Net.Http;
using System.Text.Json;
using System.Threading;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>Shared HTTP plumbing.</summary>
internal static class HttpHelpers
{
    /// <summary>The named client the plugin asks <see cref="IHttpClientFactory"/> for.</summary>
    internal const string ClientName = "KeycloakSync";

    /// <summary>Web-default JSON options (camelCase, case-insensitive).</summary>
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Links a request timeout (from the configuration) to a caller token.</summary>
    /// <param name="cancellationToken">The caller token.</param>
    /// <param name="overrideSeconds">An explicit timeout instead of the configured one.</param>
    /// <returns>A linked source the caller disposes.</returns>
    internal static CancellationTokenSource WithTimeout(CancellationToken cancellationToken, int? overrideSeconds = null)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var seconds = overrideSeconds ?? Plugin.Config.HttpTimeoutSeconds;
        cts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(seconds, 2, 120)));
        return cts;
    }

    /// <summary>Trims a trailing slash.</summary>
    /// <param name="url">The URL.</param>
    /// <returns>The trimmed URL.</returns>
    internal static string TrimSlash(string? url) => (url ?? string.Empty).Trim().TrimEnd('/');

    /// <summary>Cuts a response body down for logs and diagnostics.</summary>
    /// <param name="body">The body.</param>
    /// <param name="max">Maximum length.</param>
    /// <returns>The shortened body.</returns>
    internal static string Truncate(string? body, int max = 500)
        => string.IsNullOrEmpty(body) ? string.Empty : body.Length <= max ? body : body[..max] + "…";
}
