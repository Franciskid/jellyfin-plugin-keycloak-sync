using System;
using System.Globalization;
using System.Security.Cryptography;
using Jellyfin.Plugin.KeycloakSync.Keycloak;

namespace Jellyfin.Plugin.KeycloakSync.Security;

/// <summary>
/// Parses Jellyfin's stored PBKDF2 password hash strings (PHC-style
/// <c>$PBKDF2-SHA512$iterations=210000$&lt;HEX_SALT&gt;$&lt;HEX_HASH&gt;</c> or legacy
/// <c>$PBKDF2$...</c>) into the Keycloak-compatible <see cref="ImportedPasswordHash"/> format
/// (Base64 raw salt and Base64 raw digest). Rejects blank, malformed, weak or non-PBKDF2 hashes
/// and scrubs temporary decoded buffers from memory.
/// </summary>
public static class JellyfinPasswordHashParser
{
    /// <summary>Minimum PBKDF2 iterations accepted for migration (matches legacy Jellyfin default).</summary>
    public const int MinIterations = 1_000;

    /// <summary>Maximum PBKDF2 iterations accepted for migration (DoS ceiling).</summary>
    public const int MaxIterations = 5_000_000;

    /// <summary>Minimum salt length in bytes.</summary>
    public const int MinSaltBytes = 8;

    /// <summary>Maximum salt length in bytes.</summary>
    public const int MaxSaltBytes = 128;

    /// <summary>Minimum digest length in bytes.</summary>
    public const int MinHashBytes = 16;

    /// <summary>Maximum digest length in bytes.</summary>
    public const int MaxHashBytes = 128;

    private const int MaxStoredStringLength = 2048;

    /// <summary>Returns whether <paramref name="storedPassword"/> is a migratable PBKDF2 hash.</summary>
    /// <param name="storedPassword">The value of <c>user.Password</c>.</param>
    /// <returns>True when the hash can be imported into Keycloak.</returns>
    public static bool CanMigrate(string? storedPassword) => TryParse(storedPassword, out _);

    /// <summary>Parses a Jellyfin stored PBKDF2 hash into an <see cref="ImportedPasswordHash"/>.</summary>
    /// <param name="storedPassword">The value of <c>user.Password</c>.</param>
    /// <param name="parsed">The parsed hash on success, else null.</param>
    /// <returns>True on success.</returns>
    public static bool TryParse(string? storedPassword, out ImportedPasswordHash? parsed)
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(storedPassword) || storedPassword.Length > MaxStoredStringLength || storedPassword[0] != '$')
        {
            return false;
        }

        var parts = storedPassword.Split('$');
        // Leading '$' produces parts[0] == "".
        // Format A (with params):   $ID$iterations=210000$HEX_SALT$HEX_HASH  -> 5 parts
        // Format B (legacy legacy): $PBKDF2$HEX_SALT$HEX_HASH                -> 4 parts (default 1000 iterations)
        if (parts.Length is not (4 or 5) || parts[0].Length != 0)
        {
            return false;
        }

        var rawId = parts[1];
        string? algorithm = rawId.ToUpperInvariant() switch
        {
            "PBKDF2-SHA512" => "pbkdf2-sha512",
            "PBKDF2-SHA256" => "pbkdf2-sha256",
            "PBKDF2" => "pbkdf2",
            _ => null
        };
        if (algorithm is null)
        {
            return false;
        }

        int iterations;
        string hexSalt;
        string hexHash;
        if (parts.Length == 5)
        {
            if (!TryParseIterations(parts[2], out iterations))
            {
                return false;
            }

            hexSalt = parts[3];
            hexHash = parts[4];
        }
        else
        {
            // Only legacy SHA-1 $PBKDF2$<salt>$<hash> omits parameters (Jellyfin default = 1000).
            if (!string.Equals(algorithm, "pbkdf2", StringComparison.Ordinal))
            {
                return false;
            }

            iterations = 1_000;
            hexSalt = parts[2];
            hexHash = parts[3];
        }

        if (iterations < MinIterations || iterations > MaxIterations)
        {
            return false;
        }

        byte[]? saltBytes = null;
        byte[]? hashBytes = null;
        try
        {
            if (!TryDecodeHex(hexSalt, MinSaltBytes, MaxSaltBytes, out saltBytes)
                || !TryDecodeHex(hexHash, MinHashBytes, MaxHashBytes, out hashBytes))
            {
                return false;
            }

            parsed = new ImportedPasswordHash
            {
                Algorithm = algorithm,
                Iterations = iterations,
                SaltBase64 = Convert.ToBase64String(saltBytes!),
                HashBase64 = Convert.ToBase64String(hashBytes!)
            };
            return true;
        }
        finally
        {
            if (saltBytes is not null)
            {
                CryptographicOperations.ZeroMemory(saltBytes);
            }

            if (hashBytes is not null)
            {
                CryptographicOperations.ZeroMemory(hashBytes);
            }
        }
    }

    private static bool TryParseIterations(string paramSegment, out int iterations)
    {
        iterations = 0;
        if (string.IsNullOrWhiteSpace(paramSegment))
        {
            return false;
        }

        var pairs = paramSegment.Split(',');
        var found = false;
        foreach (var pair in pairs)
        {
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0 || eq == pair.Length - 1)
            {
                return false;
            }

            var key = pair[..eq];
            var value = pair[(eq + 1)..];
            if (!string.Equals(key, "iterations", StringComparison.OrdinalIgnoreCase))
            {
                // Fail closed on unknown KDF parameters that might alter hash verification semantics.
                return false;
            }

            if (found || !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out iterations))
            {
                return false;
            }

            found = true;
        }

        return found;
    }

    private static bool TryDecodeHex(string hex, int minBytes, int maxBytes, out byte[]? bytes)
    {
        bytes = null;
        if (string.IsNullOrEmpty(hex) || (hex.Length & 1) != 0)
        {
            return false;
        }

        var byteLen = hex.Length / 2;
        if (byteLen < minBytes || byteLen > maxBytes)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromHexString(hex);
            return bytes.Length == byteLen;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
