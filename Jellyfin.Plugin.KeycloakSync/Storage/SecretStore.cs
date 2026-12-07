using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>The secrets the plugin needs.</summary>
public enum SecretKind
{
    /// <summary>Client secret of the sign-in client (<c>jellyfin-auth</c>).</summary>
    AuthClientSecret,

    /// <summary>Client secret of the service-account client (<c>jellyfin-bridge</c>).</summary>
    BridgeClientSecret,

    /// <summary>Seerr <c>X-Api-Key</c>.</summary>
    SeerrApiKey,

    /// <summary>HMAC-SHA256 secret shared with the Guard SPI webhook sender.</summary>
    WebhookHmacSecret
}

/// <summary>What the admin API may say about a secret: never its value.</summary>
public sealed class SecretStatus
{
    /// <summary>Gets or sets a value indicating whether a value is available.</summary>
    public bool IsSet { get; set; }

    /// <summary>Gets or sets where it comes from: <c>env</c>, <c>file</c> or <c>none</c>.</summary>
    public string Source { get; set; } = "none";

    /// <summary>Gets or sets the environment variable that overrides it.</summary>
    public string EnvironmentVariable { get; set; } = string.Empty;
}

/// <summary>
/// Secrets live outside <see cref="Configuration.PluginConfiguration"/> (which Jellyfin serves to
/// any admin page) in <c>&lt;DataPath&gt;/keycloak-sync/secrets.json</c>, created mode 0600, or in
/// <c>JELLYFIN_KEYCLOAK_*</c> environment variables, which win when set. Reads are lock-free
/// snapshot reads so the authentication provider can use them without blocking.
/// </summary>
public sealed class SecretStore
{
    private static readonly IReadOnlyDictionary<SecretKind, string> EnvironmentVariables = new Dictionary<SecretKind, string>
    {
        [SecretKind.AuthClientSecret] = "JELLYFIN_KEYCLOAK_AUTH_SECRET",
        [SecretKind.BridgeClientSecret] = "JELLYFIN_KEYCLOAK_BRIDGE_SECRET",
        [SecretKind.SeerrApiKey] = "JELLYFIN_KEYCLOAK_SEERR_API_KEY",
        [SecretKind.WebhookHmacSecret] = "JELLYFIN_KEYCLOAK_WEBHOOK_SECRET"
    };

    private readonly string _path;
    private readonly ILogger<SecretStore> _logger;
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly Func<string, string?> _environment;
    private volatile Dictionary<string, string> _fileSecrets;

    /// <summary>Initializes a new instance of the <see cref="SecretStore"/> class.</summary>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    public SecretStore(KeycloakSyncPaths paths, ILogger<SecretStore> logger)
        : this(paths, logger, Environment.GetEnvironmentVariable)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SecretStore"/> class with a custom environment (tests).</summary>
    /// <param name="paths">Plugin paths.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="environment">Environment variable reader.</param>
    internal SecretStore(KeycloakSyncPaths paths, ILogger<SecretStore> logger, Func<string, string?> environment)
    {
        _path = paths.SecretsFile;
        _logger = logger;
        _environment = environment;
        _fileSecrets = Load();
    }

    /// <summary>Gets the environment variable that overrides a secret.</summary>
    /// <param name="kind">The secret.</param>
    /// <returns>The variable name.</returns>
    public static string EnvironmentVariableFor(SecretKind kind) => EnvironmentVariables[kind];

    /// <summary>Gets a secret value (environment first, then file), or null.</summary>
    /// <param name="kind">The secret.</param>
    /// <returns>The value or null.</returns>
    public string? Get(SecretKind kind)
    {
        var fromEnv = _environment(EnvironmentVariables[kind]);
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            return fromEnv.Trim();
        }

        return _fileSecrets.TryGetValue(kind.ToString(), out var value) && !string.IsNullOrEmpty(value) ? value : null;
    }

    /// <summary>Describes one secret without revealing it.</summary>
    /// <param name="kind">The secret.</param>
    /// <returns>The status.</returns>
    public SecretStatus GetStatus(SecretKind kind)
    {
        var variable = EnvironmentVariables[kind];
        if (!string.IsNullOrWhiteSpace(_environment(variable)))
        {
            return new SecretStatus { IsSet = true, Source = "env", EnvironmentVariable = variable };
        }

        var inFile = _fileSecrets.TryGetValue(kind.ToString(), out var value) && !string.IsNullOrEmpty(value);
        return new SecretStatus { IsSet = inFile, Source = inFile ? "file" : "none", EnvironmentVariable = variable };
    }

    /// <summary>Describes every secret without revealing any.</summary>
    /// <returns>Status keyed by secret name.</returns>
    public Dictionary<string, SecretStatus> GetAllStatus()
    {
        var result = new Dictionary<string, SecretStatus>(StringComparer.Ordinal);
        foreach (var kind in Enum.GetValues<SecretKind>())
        {
            result[kind.ToString()] = GetStatus(kind);
        }

        return result;
    }

    /// <summary>Stores (or, with a blank value, clears) a secret in <c>secrets.json</c>.</summary>
    /// <param name="kind">The secret.</param>
    /// <param name="value">The value; blank clears it.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    public async Task SetAsync(SecretKind kind, string? value, CancellationToken cancellationToken)
    {
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var next = new Dictionary<string, string>(_fileSecrets, StringComparer.Ordinal);
            if (string.IsNullOrWhiteSpace(value))
            {
                next.Remove(kind.ToString());
            }
            else
            {
                next[kind.ToString()] = value.Trim();
            }

            await AtomicJsonFile.WriteAsync(_path, next, ownerOnly: true, cancellationToken).ConfigureAwait(false);
            _fileSecrets = next;
            _logger.LogInformation("KeycloakSync: secret {Kind} {Action} in secrets.json.", kind, string.IsNullOrWhiteSpace(value) ? "cleared" : "updated");
        }
        finally
        {
            _writeGate.Release();
        }
    }

    private Dictionary<string, string> Load()
    {
        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (directory is not null && AtomicJsonFile.TightenDirectory(directory) is { } dirMode)
            {
                _logger.LogWarning("KeycloakSync: {Path} had mode {Mode}; tightened to 0700.", directory, dirMode);
            }

            if (AtomicJsonFile.TightenFile(_path) is { } fileMode)
            {
                _logger.LogWarning("KeycloakSync: {Path} had mode {Mode}; tightened to 0600.", _path, fileMode);
            }

            var loaded = AtomicJsonFile.Read<Dictionary<string, string>>(_path);
            return loaded is null
                ? new Dictionary<string, string>(StringComparer.Ordinal)
                : new Dictionary<string, string>(loaded, StringComparer.Ordinal);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "KeycloakSync: could not read {Path}; secrets from the file are unavailable.", _path);
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }
    }
}
