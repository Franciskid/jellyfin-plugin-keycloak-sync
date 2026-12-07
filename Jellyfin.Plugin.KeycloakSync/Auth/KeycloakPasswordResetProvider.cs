using System;
using System.Threading.Tasks;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Model.Users;

namespace Jellyfin.Plugin.KeycloakSync.Auth;

/// <summary>
/// Password reset provider assigned to Keycloak-backed users (P1-12). It never creates a PIN and
/// never mutates credentials, so Jellyfin's <c>DefaultPasswordResetProvider.RedeemPasswordResetPin</c>
/// can never end up calling <c>ChangePassword(user, pin)</c> and overwriting the Keycloak password
/// with the PIN. Users are pointed at the Keycloak Account Console instead.
/// </summary>
public sealed class KeycloakPasswordResetProvider : IPasswordResetProvider
{
    private readonly AuditLogStore _audit;

    /// <summary>Initializes a new instance of the <see cref="KeycloakPasswordResetProvider"/> class.</summary>
    /// <param name="audit">Audit log.</param>
    public KeycloakPasswordResetProvider(AuditLogStore audit)
    {
        _audit = audit;
    }

    /// <summary>Gets the id Jellyfin stores on users of this provider (the type's full name).</summary>
    public static string ProviderId => typeof(KeycloakPasswordResetProvider).FullName!;

    /// <inheritdoc />
    public string Name => "Keycloak Account Console (Keycloak Sync)";

    /// <inheritdoc />
    public bool IsEnabled => true;

    /// <summary>Builds the message shown to the user.</summary>
    /// <returns>Where to reset the password.</returns>
    public static string ResetInstructions()
        => "Reset your password in your account settings at " + KeycloakAuthenticationProvider.AccountConsoleUrl(Plugin.Config)
           + " (or use \"Forgot password?\" on that sign-in page).";

    /// <inheritdoc />
    public Task<ForgotPasswordResult> StartForgotPasswordProcess(User? user, string enteredUsername, bool isInNetwork)
    {
        _audit.Write("password.reset_redirected", "Forgot-password request sent to the Keycloak Account Console.", "info", user?.Id, user?.Username ?? enteredUsername);

        // jellyfin-web prints PinFile verbatim for the PinCode action; no PIN file is ever written and
        // RedeemPasswordResetPin below always refuses, so this is purely informational.
        return Task.FromResult(new ForgotPasswordResult
        {
            Action = ForgotPasswordAction.PinCode,
            PinFile = ResetInstructions(),
            PinExpirationDate = DateTime.UtcNow.AddMinutes(30)
        });
    }

    /// <inheritdoc />
    public Task<PinRedeemResult> RedeemPasswordResetPin(string pin)
        => Task.FromResult(new PinRedeemResult { Success = false, UsersReset = Array.Empty<string>() });
}
