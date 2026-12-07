using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using MediaBrowser.Common.Configuration;

namespace Jellyfin.Plugin.KeycloakSync.Storage;

/// <summary>Locations of the plugin's data files.</summary>
public sealed class KeycloakSyncPaths
{
    /// <summary>Initializes a new instance of the <see cref="KeycloakSyncPaths"/> class.</summary>
    /// <param name="applicationPaths">Jellyfin application paths.</param>
    public KeycloakSyncPaths(IApplicationPaths applicationPaths)
        : this(Path.Combine(applicationPaths.DataPath, "keycloak-sync"), applicationPaths.PluginConfigurationsPath, applicationPaths.ProgramDataPath)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="KeycloakSyncPaths"/> class with explicit folders (tests).</summary>
    /// <param name="dataDirectory">The plugin data folder.</param>
    /// <param name="pluginConfigurationsPath">Jellyfin's plugin configuration folder.</param>
    /// <param name="programDataPath">Jellyfin's program data folder (where local password-reset PIN files live), if known.</param>
    public KeycloakSyncPaths(string dataDirectory, string pluginConfigurationsPath, string? programDataPath = null)
    {
        DataDirectory = dataDirectory;
        PluginConfigurationsPath = pluginConfigurationsPath;
        ProgramDataPath = programDataPath;
    }

    /// <summary>Gets Jellyfin's program data folder (holds <c>passwordreset*.json</c> PIN files), or null.</summary>
    public string? ProgramDataPath { get; }

    /// <summary>Gets <c>&lt;DataPath&gt;/keycloak-sync</c>.</summary>
    public string DataDirectory { get; }

    /// <summary>Gets Jellyfin's plugin configuration folder.</summary>
    public string PluginConfigurationsPath { get; }

    /// <summary>Gets the links file.</summary>
    public string LinksFile => Path.Combine(DataDirectory, "links.json");

    /// <summary>Gets the secrets file (mode 0600).</summary>
    public string SecretsFile => Path.Combine(DataDirectory, "secrets.json");

    /// <summary>Gets the sync state file.</summary>
    public string SyncStateFile => Path.Combine(DataDirectory, "sync-state.json");

    /// <summary>Gets the audit log.</summary>
    public string AuditFile => Path.Combine(DataDirectory, "audit.jsonl");
}

/// <summary>
/// Crash-safe JSON persistence: serialize to a unique temp file in the same folder, flush, then
/// <see cref="File.Move(string, string, bool)"/> over the target. Callers serialize writers with their
/// own <see cref="SemaphoreSlim"/>.
/// </summary>
internal static class AtomicJsonFile
{
    /// <summary>Owner read/write only.</summary>
    internal const UnixFileMode OwnerOnlyFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    /// <summary>Owner read/write/execute only.</summary>
    internal const UnixFileMode OwnerOnlyDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    /// <summary>Shared serializer options (camelCase, enums as strings).</summary>
    internal static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>Reads and deserializes a file; returns null when it does not exist.</summary>
    /// <typeparam name="T">The type.</typeparam>
    /// <param name="path">The path.</param>
    /// <returns>The value, or null.</returns>
    internal static T? Read<T>(string path)
        where T : class
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var bytes = File.ReadAllBytes(path);
        return bytes.Length == 0 ? null : JsonSerializer.Deserialize<T>(bytes, Options);
    }

    /// <summary>Serializes and atomically replaces a file.</summary>
    /// <typeparam name="T">The type.</typeparam>
    /// <param name="path">The target path.</param>
    /// <param name="value">The value.</param>
    /// <param name="ownerOnly">Whether the file must be created with mode 0600 (and its folder 0700).</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    internal static async Task WriteAsync<T>(string path, T value, bool ownerOnly, CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(path)!;
        // The whole keycloak-sync folder is owner-only (0700): it holds secrets.json.
        EnsureDirectory(directory, ownerOnly: true);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Options);
        var tempPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.WriteThrough
            };
            if (ownerOnly && !OperatingSystem.IsWindows())
            {
                // Created 0600 from the first byte: the secret is never world-readable, not even briefly.
                streamOptions.UnixCreateMode = OwnerOnlyFile;
            }

            await using (var stream = new FileStream(tempPath, streamOptions))
            {
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, path, overwrite: true);

            if (ownerOnly && !OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, OwnerOnlyFile);
            }
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
        finally
        {
            if (ownerOnly)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    /// <summary>
    /// Creates a folder, owner-only when asked. An existing owner-only folder that is looser than 0700 is
    /// tightened, and its previous mode is returned so the caller can warn.
    /// </summary>
    /// <param name="directory">The folder.</param>
    /// <param name="ownerOnly">Whether to restrict it to the owner.</param>
    /// <returns>The previous (looser) mode when the folder was tightened, else null.</returns>
    internal static UnixFileMode? EnsureDirectory(string directory, bool ownerOnly)
    {
        if (!Directory.Exists(directory))
        {
            if (ownerOnly && !OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(directory, OwnerOnlyDirectory);
            }
            else
            {
                Directory.CreateDirectory(directory);
            }

            return null;
        }

        return ownerOnly ? TightenDirectory(directory) : null;
    }

    /// <summary>Tightens an existing folder to 0700. Returns the previous mode when it was looser.</summary>
    /// <param name="directory">The folder.</param>
    /// <returns>The previous mode or null.</returns>
    internal static UnixFileMode? TightenDirectory(string directory)
    {
        if (OperatingSystem.IsWindows() || !Directory.Exists(directory))
        {
            return null;
        }

        var mode = File.GetUnixFileMode(directory);
        if ((mode & ~OwnerOnlyDirectory) == 0)
        {
            return null;
        }

        File.SetUnixFileMode(directory, OwnerOnlyDirectory);
        return mode;
    }

    /// <summary>Tightens an existing file to 0600. Returns the previous mode when it was looser.</summary>
    /// <param name="path">The file.</param>
    /// <returns>The previous mode or null.</returns>
    internal static UnixFileMode? TightenFile(string path)
    {
        if (OperatingSystem.IsWindows() || !File.Exists(path))
        {
            return null;
        }

        var mode = File.GetUnixFileMode(path);
        if ((mode & ~OwnerOnlyFile) == 0)
        {
            return null;
        }

        File.SetUnixFileMode(path, OwnerOnlyFile);
        return mode;
    }

    /// <summary>
    /// Tightens a plugin data file to 0600 and its folder to 0700, logging a warning naming the previous
    /// mode when either was looser. Failures are logged, never thrown (a read-only mount must not stop
    /// the plugin from loading).
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="logger">Logger.</param>
    internal static void TightenWithWarning(string path, Microsoft.Extensions.Logging.ILogger logger)
    {
        try
        {
            var directory = Path.GetDirectoryName(path);
            if (directory is not null && TightenDirectory(directory) is { } dirMode)
            {
                Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, "KeycloakSync: {Path} had mode {Mode}; tightened to 0700.", directory, dirMode);
            }

            if (TightenFile(path) is { } fileMode)
            {
                Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, "KeycloakSync: {Path} had mode {Mode}; tightened to 0600.", path, fileMode);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, ex, "KeycloakSync: could not restrict the permissions of {Path}; it may be readable by other local users.", path);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Best effort.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort.
        }
    }
}
