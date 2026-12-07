using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Jellyfin.Plugin.KeycloakSync.Keycloak;

/// <summary>Subset of Keycloak's <c>UserRepresentation</c>.</summary>
public sealed class KeycloakUser
{
    /// <summary>Gets or sets the user id (<c>sub</c>).</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the username.</summary>
    [JsonPropertyName("username")]
    public string Username { get; set; } = string.Empty;

    /// <summary>Gets or sets the email.</summary>
    [JsonPropertyName("email")]
    public string? Email { get; set; }

    /// <summary>Gets or sets the first name.</summary>
    [JsonPropertyName("firstName")]
    public string? FirstName { get; set; }

    /// <summary>Gets or sets the last name.</summary>
    [JsonPropertyName("lastName")]
    public string? LastName { get; set; }

    /// <summary>Gets or sets a value indicating whether the user is enabled.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the email is verified.</summary>
    [JsonPropertyName("emailVerified")]
    public bool EmailVerified { get; set; }

    /// <summary>Gets or sets the creation time (epoch ms).</summary>
    [JsonPropertyName("createdTimestamp")]
    public long? CreatedTimestamp { get; set; }

    /// <summary>Gets or sets the user-storage federation link (LDAP/Kerberos), if any.</summary>
    [JsonPropertyName("federationLink")]
    public string? FederationLink { get; set; }

    /// <summary>Gets or sets the client this user is the service account of, if any.</summary>
    [JsonPropertyName("serviceAccountClientId")]
    public string? ServiceAccountClientId { get; set; }

    /// <summary>Gets or sets pending required actions.</summary>
    [JsonPropertyName("requiredActions")]
    public List<string>? RequiredActions { get; set; }
}

/// <summary>Subset of Keycloak's <c>GroupRepresentation</c>.</summary>
public sealed class KeycloakGroup
{
    /// <summary>Gets or sets the id.</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the name.</summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets the full path, e.g. <c>/jellyfin-managed</c>.</summary>
    [JsonPropertyName("path")]
    public string? Path { get; set; }

    /// <summary>Gets or sets the parent group id (Keycloak 23+).</summary>
    [JsonPropertyName("parentId")]
    public string? ParentId { get; set; }

    /// <summary>Gets or sets the subgroup count (Keycloak 23+).</summary>
    [JsonPropertyName("subGroupCount")]
    public long? SubGroupCount { get; set; }

    /// <summary>Gets the effective path (falls back to <c>/name</c>).</summary>
    [JsonIgnore]
    public string EffectivePath => string.IsNullOrEmpty(Path) ? "/" + Name : Path!;
}

/// <summary>Subset of Keycloak's <c>RoleRepresentation</c>.</summary>
public sealed class KeycloakRole
{
    /// <summary>Gets or sets the id.</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the name.</summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the role is composite.</summary>
    [JsonPropertyName("composite")]
    public bool Composite { get; set; }

    /// <summary>Gets or sets a value indicating whether the role is a client role.</summary>
    [JsonPropertyName("clientRole")]
    public bool ClientRole { get; set; }

    /// <summary>Gets or sets the realm id or client UUID that owns the role.</summary>
    [JsonPropertyName("containerId")]
    public string? ContainerId { get; set; }
}

/// <summary>Subset of Keycloak's <c>ClientRepresentation</c>.</summary>
public sealed class KeycloakClient
{
    /// <summary>Gets or sets the internal UUID.</summary>
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the client id.</summary>
    [JsonPropertyName("clientId")]
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether the client is enabled.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    /// <summary>Gets or sets a value indicating whether Direct Access Grants are on.</summary>
    [JsonPropertyName("directAccessGrantsEnabled")]
    public bool? DirectAccessGrantsEnabled { get; set; }

    /// <summary>Gets or sets a value indicating whether the standard (browser) flow is on.</summary>
    [JsonPropertyName("standardFlowEnabled")]
    public bool? StandardFlowEnabled { get; set; }

    /// <summary>Gets or sets a value indicating whether service accounts are on.</summary>
    [JsonPropertyName("serviceAccountsEnabled")]
    public bool? ServiceAccountsEnabled { get; set; }
}

/// <summary>Subset of Keycloak's <c>AdminEventRepresentation</c>.</summary>
public sealed class KeycloakAdminEvent
{
    /// <summary>Gets or sets the event id (Keycloak 23+).</summary>
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    /// <summary>Gets or sets the event time (epoch ms).</summary>
    [JsonPropertyName("time")]
    public long Time { get; set; }

    /// <summary>Gets or sets the realm id.</summary>
    [JsonPropertyName("realmId")]
    public string? RealmId { get; set; }

    /// <summary>Gets or sets the operation (<c>CREATE</c>, <c>UPDATE</c>, <c>DELETE</c>, <c>ACTION</c>).</summary>
    [JsonPropertyName("operationType")]
    public string? OperationType { get; set; }

    /// <summary>Gets or sets the resource type, e.g. <c>USER</c>.</summary>
    [JsonPropertyName("resourceType")]
    public string? ResourceType { get; set; }

    /// <summary>Gets or sets the resource path, e.g. <c>users/{id}/role-mappings/realm</c>.</summary>
    [JsonPropertyName("resourcePath")]
    public string? ResourcePath { get; set; }

    /// <summary>Gets the stable dedupe key (the id, or a synthetic key on old Keycloak versions).</summary>
    [JsonIgnore]
    public string DedupeKey => !string.IsNullOrEmpty(Id)
        ? Id!
        : string.Concat(Time.ToString(System.Globalization.CultureInfo.InvariantCulture), "|", OperationType, "|", ResourceType, "|", ResourcePath);
}

/// <summary>Subset of Keycloak's <c>RealmRepresentation</c>.</summary>
public sealed class KeycloakRealm
{
    /// <summary>Gets or sets the realm name.</summary>
    [JsonPropertyName("realm")]
    public string? Realm { get; set; }

    /// <summary>Gets or sets a value indicating whether brute-force detection is on.</summary>
    [JsonPropertyName("bruteForceProtected")]
    public bool? BruteForceProtected { get; set; }

    /// <summary>Gets or sets a value indicating whether lockouts are permanent.</summary>
    [JsonPropertyName("permanentLockout")]
    public bool? PermanentLockout { get; set; }

    /// <summary>Gets or sets the failure factor.</summary>
    [JsonPropertyName("failureFactor")]
    public int? FailureFactor { get; set; }

    /// <summary>Gets or sets a value indicating whether admin events are stored.</summary>
    [JsonPropertyName("adminEventsEnabled")]
    public bool? AdminEventsEnabled { get; set; }

    /// <summary>Gets or sets the immutable realm id.</summary>
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    /// <summary>Gets or sets how long admin events are kept, in seconds (top-level on some Keycloak versions).</summary>
    [JsonPropertyName("adminEventsExpiration")]
    public long? AdminEventsExpiration { get; set; }

    /// <summary>Gets or sets realm attributes (holds <c>adminEventsExpiration</c>).</summary>
    [JsonPropertyName("attributes")]
    public Dictionary<string, string>? Attributes { get; set; }

    /// <summary>Gets the admin-event retention in seconds when Keycloak reports one (attribute or top-level), else null.</summary>
    [JsonIgnore]
    public long? AdminEventsExpirationSeconds
    {
        get
        {
            if (AdminEventsExpiration is > 0)
            {
                return AdminEventsExpiration;
            }

            return Attributes is not null
                && Attributes.TryGetValue("adminEventsExpiration", out var raw)
                && long.TryParse(raw, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
                && seconds > 0
                    ? seconds
                    : null;
        }
    }
}

/// <summary>Subset of Keycloak's <c>RequiredActionProviderRepresentation</c>.</summary>
public sealed class KeycloakRequiredAction
{
    /// <summary>Gets or sets the alias.</summary>
    [JsonPropertyName("alias")]
    public string Alias { get; set; } = string.Empty;

    /// <summary>Gets or sets the display name.</summary>
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    /// <summary>Gets or sets the provider id.</summary>
    [JsonPropertyName("providerId")]
    public string? ProviderId { get; set; }

    /// <summary>Gets or sets a value indicating whether it is enabled.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    /// <summary>Gets or sets a value indicating whether it is added to every new user.</summary>
    [JsonPropertyName("defaultAction")]
    public bool DefaultAction { get; set; }
}

/// <summary>Outcome of looking up one Keycloak user by id.</summary>
public enum KeycloakLookupStatus
{
    /// <summary>The user exists.</summary>
    Found,

    /// <summary>HTTP 404 whose body says <c>User not found</c>.</summary>
    UserNotFound,

    /// <summary>HTTP 404 for something else (realm not found, wrong path...). Never treated as a deletion.</summary>
    OtherNotFound,

    /// <summary>Any other failure.</summary>
    Error,

    /// <summary>
    /// The user exists but is a protected account the backend refuses to expose (Guard SPI 403
    /// <c>SERVICE_ACCOUNT</c>). Never a deletion, never eligible.
    /// </summary>
    Protected
}

/// <summary>Result of <see cref="IKeycloakAdminClient.LookupUserAsync"/>.</summary>
public sealed class KeycloakUserLookup
{
    /// <summary>Gets or sets the status.</summary>
    public KeycloakLookupStatus Status { get; set; }

    /// <summary>Gets or sets the user when found.</summary>
    public KeycloakUser? User { get; set; }

    /// <summary>Gets or sets the raw response body (for 404 classification and diagnostics).</summary>
    public string? RawBody { get; set; }

    /// <summary>Gets or sets the error detail.</summary>
    public string? Error { get; set; }

    /// <summary>Gets or sets the HTTP status of the observation, when there was a response.</summary>
    public int? HttpStatus { get; set; }

    /// <summary>Gets or sets the Guard SPI verdict that came with the same observation (Guard backend only).</summary>
    public GuardSpiVerdict? GuardVerdict { get; set; }
}

/// <summary>
/// A parsed PBKDF2 password hash migrated from Jellyfin to Keycloak on new media-user creation.
/// Never logged or exposed by <see cref="ToString"/>.
/// </summary>
public sealed class ImportedPasswordHash
{
    /// <summary>Gets or sets the Keycloak PBKDF2 algorithm id (<c>pbkdf2-sha512</c>, <c>pbkdf2-sha256</c>, or <c>pbkdf2</c>).</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>Gets or sets the PBKDF2 iteration count.</summary>
    public int Iterations { get; set; }

    /// <summary>Gets or sets the Base64-encoded raw salt bytes.</summary>
    public string SaltBase64 { get; set; } = string.Empty;

    /// <summary>Gets or sets the Base64-encoded raw digest bytes.</summary>
    public string HashBase64 { get; set; } = string.Empty;

    /// <inheritdoc />
    public override string ToString() => $"ImportedPasswordHash({Algorithm}, iterations={Iterations}, [redacted])";
}

/// <summary>Request to create a media-only Keycloak user.</summary>
public sealed class CreateKeycloakUserRequest
{
    /// <summary>Gets or sets the username.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Gets or sets the email.</summary>
    public string? Email { get; set; }

    /// <summary>Gets or sets the first name.</summary>
    public string? FirstName { get; set; }

    /// <summary>Gets or sets the last name.</summary>
    public string? LastName { get; set; }

    /// <summary>Gets or sets the initial password (non-temporary; required actions would block sign-in).</summary>
    public string? Password { get; set; }

    /// <summary>
    /// Gets or sets an imported PBKDF2 password hash migrated from an existing Jellyfin user
    /// (Guard SPI only; mutually exclusive with <see cref="Password"/> and <see cref="SendUpdatePasswordEmail"/>).
    /// </summary>
    public ImportedPasswordHash? PasswordHash { get; set; }

    /// <summary>Gets or sets the realm roles to grant.</summary>
    public List<string> RealmRoles { get; set; } = new();

    /// <summary>
    /// Gets or sets a value indicating whether Keycloak should email an UPDATE_PASSWORD link instead
    /// of setting <see cref="Password"/> (Guard SPI only; mutually exclusive with a password).
    /// </summary>
    public bool SendUpdatePasswordEmail { get; set; }

    /// <summary>
    /// Gets or sets the eligibility audit run against the staged (still disabled, password-less) user on
    /// the stock Admin API path. It returns the blockers; any blocker aborts and deletes the staged user.
    /// </summary>
    [JsonIgnore]
    public Func<string, CancellationToken, Task<IReadOnlyList<string>>>? StagedEligibilityAudit { get; set; }
}

/// <summary>Result of creating a media-only Keycloak user.</summary>
public sealed class KeycloakCreateResult
{
    /// <summary>Gets or sets the new user's id.</summary>
    public string Sub { get; set; } = string.Empty;

    /// <summary>Gets or sets how the password was provisioned: <c>none</c>, <c>password_set</c>, <c>hash_imported</c>, <c>email_queued</c> or <c>email_failed</c>.</summary>
    public string PasswordSetup { get; set; } = "none";
}

/// <summary>Thrown when Keycloak returns an unexpected response.</summary>
public class KeycloakApiException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="KeycloakApiException"/> class.</summary>
    /// <param name="message">The message.</param>
    /// <param name="statusCode">The HTTP status code, when there was a response.</param>
    /// <param name="body">The response body.</param>
    public KeycloakApiException(string message, int? statusCode = null, string? body = null)
        : base(message)
    {
        StatusCode = statusCode;
        Body = body;
    }

    /// <summary>Initializes a new instance of the <see cref="KeycloakApiException"/> class.</summary>
    public KeycloakApiException()
        : base("Keycloak request failed.")
    {
    }

    /// <summary>Initializes a new instance of the <see cref="KeycloakApiException"/> class.</summary>
    /// <param name="message">The message.</param>
    public KeycloakApiException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="KeycloakApiException"/> class.</summary>
    /// <param name="message">The message.</param>
    /// <param name="innerException">The cause.</param>
    public KeycloakApiException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Gets the HTTP status code.</summary>
    public int? StatusCode { get; }

    /// <summary>Gets the response body.</summary>
    public string? Body { get; }

    /// <summary>Gets a value indicating whether Keycloak refused for lack of permission.</summary>
    public bool IsForbidden => StatusCode == 403;

    /// <summary>Gets or sets the structured Guard SPI error body, when the Guard SPI answered.</summary>
    public GuardSpiErrorWire? GuardError { get; set; }

    /// <summary>Gets or sets a value indicating whether the response broke the documented wire contract.</summary>
    public bool IsProtocolError { get; set; }
}
