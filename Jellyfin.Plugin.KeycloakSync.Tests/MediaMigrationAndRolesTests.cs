using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Jellyfin.Data;
using Jellyfin.Data.Queries;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Entities.Security;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.KeycloakSync.Auth;
using Jellyfin.Plugin.KeycloakSync.Configuration;
using Jellyfin.Plugin.KeycloakSync.Keycloak;
using Jellyfin.Plugin.KeycloakSync.Lifecycle;
using Jellyfin.Plugin.KeycloakSync.Models;
using Jellyfin.Plugin.KeycloakSync.Security;
using Jellyfin.Plugin.KeycloakSync.Seerr;
using Jellyfin.Plugin.KeycloakSync.Storage;
using MediaBrowser.Controller.Devices;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Querying;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

[Collection("PluginConfig")]
public sealed class MediaMigrationAndRolesTests : IDisposable
{
    private readonly PluginConfigFixture _pluginFixture;
    private readonly TempPluginPaths _temp = new();
    private readonly FakeTimeProvider _time = new();
    private readonly string _programData;
    private readonly KeycloakSyncPaths _paths;
    private readonly Dictionary<Guid, User> _db = new();
    private readonly Mock<IUserManager> _users = new();
    private readonly LinkStore _links;
    private readonly SyncStateStore _state;
    private readonly AuditLogStore _audit;

    public MediaMigrationAndRolesTests(PluginConfigFixture pluginFixture)
    {
        _pluginFixture = pluginFixture;
        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.AuthClientId = "jellyfin-auth";
            c.BridgeClientId = "jellyfin-bridge";
            c.ManagedGroupName = "jellyfin-managed";
            c.JellyfinUserRole = "jellyfin-user";
            c.SeerrUserRole = "seerr-user";
            c.OutboundMode = OutboundMutationMode.GuardSpi;
            c.ShadowMode = false;
            c.EnableInboundSync = true;
        });

        _programData = Path.Combine(_temp.RootDirectory, "program-data");
        Directory.CreateDirectory(_programData);
        _paths = new KeycloakSyncPaths(_temp.DataDirectory, _temp.PluginConfigurationsPath, _programData);
        _links = new LinkStore(_paths, NullLogger<LinkStore>.Instance);
        _state = new SyncStateStore(_paths, NullLogger<SyncStateStore>.Instance);
        _audit = new AuditLogStore(_paths, NullLogger<AuditLogStore>.Instance);

        _users.Setup(u => u.GetUsers()).Returns(() => _db.Values.Select(Copy).ToList());
        _users.Setup(u => u.GetUserById(It.IsAny<Guid>())).Returns((Guid id) => _db.TryGetValue(id, out var row) ? Copy(row) : null);
        _users.Setup(u => u.UpdateUserAsync(It.IsAny<User>())).Returns((User u) =>
        {
            _db[u.Id] = Copy(u);
            return Task.CompletedTask;
        });
        _users.Setup(u => u.ChangePassword(It.IsAny<Guid>(), It.IsAny<string>())).Returns((Guid id, string _) =>
        {
            _db[id].Password = UserMutationService.CreateUnusableLocalHash();
            return Task.CompletedTask;
        });
        _users.Setup(u => u.GetAuthenticationProviders()).Returns(Array.Empty<MediaBrowser.Model.Dto.NameIdPair>());
        _users.Setup(u => u.GetPasswordResetProviders()).Returns(Array.Empty<MediaBrowser.Model.Dto.NameIdPair>());
    }

    public void Dispose()
    {
        _pluginFixture.Reset();
        _temp.Dispose();
    }

    // ------------------------------------------------------------------ JellyfinPasswordHashParser

    [Fact]
    public void PasswordHashParser_ParsesValidJellyfinPbkdf2Hashes_AndRedactsToString()
    {
        var salt = RandomNumberGenerator.GetBytes(64);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes("MyRealJellyfinPass!42"), salt, 210_000, HashAlgorithmName.SHA512, 64);
        var stored = $"$PBKDF2-SHA512$iterations=210000${Convert.ToHexString(salt)}${Convert.ToHexString(hash)}";

        Assert.True(JellyfinPasswordHashParser.CanMigrate(stored));
        Assert.True(JellyfinPasswordHashParser.TryParse(stored, out var parsed));
        Assert.NotNull(parsed);
        Assert.Equal("pbkdf2-sha512", parsed!.Algorithm);
        Assert.Equal(210_000, parsed.Iterations);
        Assert.Equal(salt, Convert.FromBase64String(parsed.SaltBase64));
        Assert.Equal(hash, Convert.FromBase64String(parsed.HashBase64));

        // Redaction guarantee: ToString never exposes raw salt or hash.
        var str = parsed.ToString();
        Assert.DoesNotContain(parsed.SaltBase64, str, StringComparison.Ordinal);
        Assert.DoesNotContain(parsed.HashBase64, str, StringComparison.Ordinal);
        Assert.Contains("[redacted]", str, StringComparison.Ordinal);

        // SHA-256 and legacy SHA-1 (both explicit iterations and legacy parameterless form).
        var sha256Stored = $"$PBKDF2-SHA256$iterations=100000${Convert.ToHexString(salt[..16])}${Convert.ToHexString(hash[..32])}";
        Assert.True(JellyfinPasswordHashParser.TryParse(sha256Stored, out var p256));
        Assert.Equal("pbkdf2-sha256", p256!.Algorithm);
        Assert.Equal(100_000, p256.Iterations);

        var legacyNoParams = $"$PBKDF2${Convert.ToHexString(salt[..16])}${Convert.ToHexString(hash[..32])}";
        Assert.True(JellyfinPasswordHashParser.TryParse(legacyNoParams, out var pLegacy));
        Assert.Equal("pbkdf2", pLegacy!.Algorithm);
        Assert.Equal(1_000, pLegacy.Iterations);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("plaintext")]
    [InlineData("$MD5$iterations=1000$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$SHA1$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$iterations=500$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$iterations=9000000$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$iterations=210000$01020304050607$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$iterations=210000$0102030405060708$0102030405060708090A0B0C0D0E0F")]
    [InlineData("$PBKDF2-SHA512$iterations=210000,extra=1$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$0102030405060708$0102030405060708090A0B0C0D0E0F10")]
    [InlineData("$PBKDF2-SHA512$iterations=210000$ZZZZZZZZZZZZZZZZ$0102030405060708090A0B0C0D0E0F10")]
    public void PasswordHashParser_RejectsInvalidUnsupportedOrWeakHashes(string? candidate)
    {
        Assert.False(JellyfinPasswordHashParser.CanMigrate(candidate));
        Assert.False(JellyfinPasswordHashParser.TryParse(candidate, out var parsed));
        Assert.Null(parsed);
    }

    // ------------------------------------------------------------------ Guard SPI capabilities, hash import & media-roles

    [Fact]
    public async Task GuardSpi_CreateWithPasswordHash_AndUpdateMediaRoles_FollowWireContract()
    {
        string? capturedCreateBody = null;
        string? capturedRolesBody = null;

        var handler = new StubHttpMessageHandler(req =>
        {
            var path = req.Uri.AbsolutePath;
            if (path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject
                {
                    ["issuer"] = "https://auth.example.com/realms/media",
                    ["token_endpoint"] = "https://auth.example.com/realms/media/protocol/openid-connect/token",
                    ["jwks_uri"] = "https://auth.example.com/realms/media/protocol/openid-connect/certs"
                });
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject { ["access_token"] = FakeBridgeJwt(), ["expires_in"] = 300 });
            }

            if (path.EndsWith("/media-bridge/health", StringComparison.Ordinal))
            {
                return JsonResponse(HealthFixture(new[] { "media-roles", "password-hash-import" }));
            }

            if (req.Method == HttpMethod.Post && path.EndsWith("/media-bridge/users", StringComparison.Ordinal))
            {
                capturedCreateBody = req.Body;
                return JsonResponse(UserFixture("sub-migrated", "maman", eligible: true, roles: new[] { "jellyfin-user" }, passwordSetup: "hash_imported"), HttpStatusCode.Created);
            }

            if (req.Method == HttpMethod.Post && path.EndsWith("/media-bridge/users/sub-protected/media-roles", StringComparison.Ordinal))
            {
                capturedRolesBody = req.Body;
                return JsonResponse(UserFixture("sub-protected", "antoine", eligible: false, roles: new[] { "jellyfin-user" }, refusalReasons: new[] { "NOT_IN_MANAGED_GROUP" }));
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var (router, guard) = BuildGuardRouter(handler);
        var probe = await router.DetectGuardSpiAsync(true, CancellationToken.None);
        Assert.Equal(GuardSpiProbeStatus.Healthy, probe.Status);
        Assert.True(probe.Health!.HasCapability("media-roles"));
        Assert.True(probe.Health.HasCapability("password-hash-import"));

        var imported = new ImportedPasswordHash
        {
            Algorithm = "pbkdf2-sha512",
            Iterations = 210_000,
            SaltBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
            HashBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))
        };

        // Mutually exclusive password + passwordHash rejected client-side.
        await Assert.ThrowsAsync<ArgumentException>(() => guard.CreateMediaUserAsync(
            new CreateKeycloakUserRequest { Username = "maman", Password = "secret", PasswordHash = imported },
            CancellationToken.None));

        var created = await guard.CreateMediaUserAsync(
            new CreateKeycloakUserRequest { Username = "maman", Email = "maman@example.com", PasswordHash = imported, RealmRoles = new List<string> { "jellyfin-user" } },
            CancellationToken.None);
        Assert.Equal("sub-migrated", created.Sub);
        Assert.Equal("hash_imported", created.PasswordSetup);

        Assert.NotNull(capturedCreateBody);
        using (var doc = JsonDocument.Parse(capturedCreateBody!))
        {
            Assert.False(doc.RootElement.TryGetProperty("password", out _));
            var ph = doc.RootElement.GetProperty("passwordHash");
            Assert.Equal("pbkdf2-sha512", ph.GetProperty("algorithm").GetString());
            Assert.Equal(210_000, ph.GetProperty("iterations").GetInt32());
            Assert.Equal(imported.SaltBase64, ph.GetProperty("salt").GetString());
            Assert.Equal(imported.HashBase64, ph.GetProperty("hash").GetString());
        }

        // Direct media-role grant on a protected (multi-app) user.
        var verdict = await guard.UpdateMediaRolesAsync("sub-protected", new[] { "jellyfin-user" }, Array.Empty<string>(), CancellationToken.None);
        Assert.Equal("sub-protected", verdict.User.Id);
        Assert.Contains("jellyfin-user", verdict.EffectiveRealmRoles);
        Assert.False(verdict.Eligible);
        Assert.NotNull(capturedRolesBody);
        using (var doc = JsonDocument.Parse(capturedRolesBody!))
        {
            Assert.Equal(new[] { "jellyfin-user" }, doc.RootElement.GetProperty("grant").EnumerateArray().Select(e => e.GetString()));
            Assert.Empty(doc.RootElement.GetProperty("revoke").EnumerateArray());
        }
    }

    // ------------------------------------------------------------------ Provisioning: KeepExistingPassword + UpdateMediaRoles

    [Fact]
    public async Task CreateKeycloakForExistingUser_KeepExistingPassword_ImportsHashAndScrubsLocalHash()
    {
        var realSalt = RandomNumberGenerator.GetBytes(64);
        var realHash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes("OldJellyfinSecret!"), realSalt, 210_000, HashAlgorithmName.SHA512, 64);
        var originalStoredHash = $"$PBKDF2-SHA512$iterations=210000${Convert.ToHexString(realSalt)}${Convert.ToHexString(realHash)}";

        var papa = Seed(UserFactory.Create("papa", keycloakProvider: false), originalStoredHash);
        var blankPwUser = Seed(UserFactory.Create("blank", keycloakProvider: false), null);
        var antoine = Seed(UserFactory.Create("antoine", keycloakProvider: true), UserMutationService.CreateUnusableLocalHash());
        await _links.AddAsync(new LinkRecord { JellyfinUserId = antoine.Id, KeycloakSub = "sub-antoine", KeycloakUsername = "antoine", HasJellyfinRole = false, MediaOnly = false }, CancellationToken.None);

        var sawHashImport = false;
        var handler = new StubHttpMessageHandler(req =>
        {
            var path = req.Uri.AbsolutePath;
            var query = req.Uri.Query;
            if (path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject
                {
                    ["issuer"] = "https://auth.example.com/realms/media",
                    ["token_endpoint"] = "https://auth.example.com/realms/media/protocol/openid-connect/token",
                    ["jwks_uri"] = "https://auth.example.com/realms/media/protocol/openid-connect/certs"
                });
            }

            if (path.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject { ["access_token"] = FakeBridgeJwt(), ["expires_in"] = 300 });
            }

            if (path.EndsWith("/media-bridge/health", StringComparison.Ordinal))
            {
                return JsonResponse(HealthFixture(new[] { "media-roles", "password-hash-import" }));
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/media-bridge/users", StringComparison.Ordinal) && query.Contains("username=", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject { ["first"] = 0, ["max"] = 1, ["count"] = 0, ["rawCount"] = 0, ["hasMore"] = false, ["users"] = new JsonArray() });
            }

            if (req.Method == HttpMethod.Post && path.EndsWith("/media-bridge/users", StringComparison.Ordinal))
            {
                using var doc = JsonDocument.Parse(req.Body!);
                sawHashImport = doc.RootElement.TryGetProperty("passwordHash", out var ph)
                    && ph.GetProperty("algorithm").GetString() == "pbkdf2-sha512"
                    && !doc.RootElement.TryGetProperty("password", out _);
                return JsonResponse(UserFixture("sub-papa", "papa", eligible: true, roles: new[] { "jellyfin-user" }, passwordSetup: "hash_imported"), HttpStatusCode.Created);
            }

            if (req.Method == HttpMethod.Post && path.EndsWith("/media-bridge/users/sub-antoine/media-roles", StringComparison.Ordinal))
            {
                using var doc = JsonDocument.Parse(req.Body!);
                var grants = doc.RootElement.GetProperty("grant").EnumerateArray().Select(e => e.GetString()).ToList();
                if (grants.Contains("admin"))
                {
                    return JsonResponse(new JsonObject { ["error"] = "Requested roles are not in the media allowlist", ["disallowedRoles"] = new JsonArray("admin") }, HttpStatusCode.Forbidden);
                }

                var roles = grants.Contains("seerr-user") ? new[] { "jellyfin-user", "seerr-user" } : new[] { "jellyfin-user" };
                return JsonResponse(UserFixture("sub-antoine", "antoine", eligible: false, roles: roles, refusalReasons: new[] { "NOT_IN_MANAGED_GROUP" }));
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/api/v1/user", StringComparison.Ordinal))
            {
                return JsonResponse(new JsonObject
                {
                    ["results"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["id"] = 14,
                            ["permissions"] = 64,
                            ["jellyfinUserId"] = antoine.Id.ToString("N"),
                            ["jellyfinUsername"] = "antoine"
                        }
                    }
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        _pluginFixture.Configure(c =>
        {
            c.KeycloakPublicUrl = "https://auth.example.com";
            c.Realm = "media";
            c.AuthClientId = "jellyfin-auth";
            c.BridgeClientId = "jellyfin-bridge";
            c.ManagedGroupName = "jellyfin-managed";
            c.JellyfinUserRole = "jellyfin-user";
            c.SeerrUserRole = "seerr-user";
            c.OutboundMode = OutboundMutationMode.GuardSpi;
            c.ShadowMode = true;
            c.EnableInboundSync = true;
            c.EnableSeerrSync = true;
            c.SeerrUrl = "http://seerr:5055";
        });

        var (router, _) = BuildGuardRouter(handler);
        var evaluator = new MutationGuardEvaluator(router, _time, NullLogger<MutationGuardEvaluator>.Instance);
        var mutations = BuildMutations();
        var secrets = new SecretStore(_paths, NullLogger<SecretStore>.Instance, name => name == SecretStore.EnvironmentVariableFor(SecretKind.SeerrApiKey) ? "seerr-key" : null);
        var seerr = new SeerrSyncClient(new SingleClientFactory(handler), secrets, NullLogger<SeerrSyncClient>.Instance);
        var provisioning = new MediaUserProvisioningService(_users.Object, router, evaluator, mutations, _links, seerr, new SyncSuppressionRegistry(_time), _audit, _paths, NullLogger<MediaUserProvisioningService>.Instance);

        // 1. Blank local password refused when KeepExistingPassword = true.
        var refusedBlank = await provisioning.CreateKeycloakAccountForExistingUserAsync(
            blankPwUser.Id,
            new CreateMediaUserRequest { Username = "blank", KeepExistingPassword = true },
            CancellationToken.None);
        Assert.False(refusedBlank.Success);
        Assert.Contains("migratable", refusedBlank.Message, StringComparison.OrdinalIgnoreCase);

        // 2. Real PBKDF2 hash imported, user linked, and local Jellyfin hash scrubbed immediately!
        var migrated = await provisioning.CreateKeycloakAccountForExistingUserAsync(
            papa.Id,
            new CreateMediaUserRequest { Username = "papa", Email = "papa@example.com", FirstName = "Papa", LastName = "User", KeepExistingPassword = true, AllowPasswordSync = true },
            CancellationToken.None);
        Assert.True(migrated.Success, migrated.Message);
        Assert.True(sawHashImport);
        Assert.Equal(KeycloakAuthenticationProvider.ProviderId, _db[papa.Id].AuthenticationProviderId);
        Assert.NotEqual(originalStoredHash, _db[papa.Id].Password);
        Assert.StartsWith("$PBKDF2-SHA512$", _db[papa.Id].Password, StringComparison.Ordinal);

        // 3. Direct media-role grant succeeds on protected account, while disallowed role is refused.
        var granted = await provisioning.UpdateMediaRolesAsync(antoine.Id, new[] { "jellyfin-user" }, Array.Empty<string>(), CancellationToken.None);
        Assert.True(granted.Success, granted.Message);
        Assert.True(_links.GetByJellyfinUserId(antoine.Id)!.HasJellyfinRole);
        Assert.False(_links.GetByJellyfinUserId(antoine.Id)!.MediaOnly);

        // 4. Granting seerr-user immediately reconciles with existing Seerr account by Jellyfin ID (even in ShadowMode).
        var grantedSeerr = await provisioning.UpdateMediaRolesAsync(antoine.Id, new[] { "seerr-user" }, Array.Empty<string>(), CancellationToken.None);
        Assert.True(grantedSeerr.Success, grantedSeerr.Message);
        Assert.True(_links.GetByJellyfinUserId(antoine.Id)!.HasSeerrRole);
        Assert.Equal(14, _links.GetByJellyfinUserId(antoine.Id)!.SeerrUserId);
        Assert.False(_links.GetByJellyfinUserId(antoine.Id)!.SeerrRevokedByPlugin);

        var refusedRole = await provisioning.UpdateMediaRolesAsync(antoine.Id, new[] { "admin" }, Array.Empty<string>(), CancellationToken.None);
        Assert.False(refusedRole.Success);
        Assert.Contains("disallowedRoles=admin", refusedRole.Message, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ Per-account SyncStatusFromKeycloak (non-admin + opted-in admin)

    [Fact]
    public async Task PerAccountStatusSync_SupportsNonAdminOptOut_AndSafeAdminOptIn()
    {
        var config = Plugin.Config;
        config.EnableInboundHardDelete = true;
        config.DeleteGracePeriodDays = 0;
        var now = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

        // 1. Non-admin opt-out: planner emits no actions.
        var optedOutLink = new LinkRecord { JellyfinUserId = Guid.NewGuid(), KeycloakSub = "sub-optout", SyncStatusFromKeycloak = false };
        var optOutPlan = InboundSyncPlanner.Plan(new UserSyncInput
        {
            Link = optedOutLink,
            JellyfinUsername = "alice",
            IsAdministrator = false,
            LookupStatus = KeycloakLookupStatus.Found,
            KeycloakUser = new KeycloakUser { Id = "sub-optout", Username = "alice", Enabled = false },
            HasJellyfinRole = false,
            SeerrEnabled = true
        }, config, now);
        Assert.Empty(optOutPlan.Actions);
        Assert.Contains("turned off", optOutPlan.Note, StringComparison.OrdinalIgnoreCase);

        // 2. Admin default (null): planner skips.
        var adminDefaultLink = new LinkRecord { JellyfinUserId = Guid.NewGuid(), KeycloakSub = "sub-admin", SyncStatusFromKeycloak = null };
        var adminDefaultPlan = InboundSyncPlanner.Plan(new UserSyncInput
        {
            Link = adminDefaultLink,
            JellyfinUsername = "francois",
            IsAdministrator = true,
            LookupStatus = KeycloakLookupStatus.Found,
            KeycloakUser = new KeycloakUser { Id = "sub-admin", Username = "francois", Enabled = false },
            HasJellyfinRole = false,
            SeerrEnabled = true
        }, config, now);
        Assert.Empty(adminDefaultPlan.Actions);

        // 3. Admin opted IN: disables on Keycloak disable/role loss, re-enables on restore, NEVER Seerr, NEVER deletes even on confirmed 404 with hard-delete=true!
        var adminOptInLink = new LinkRecord { JellyfinUserId = Guid.NewGuid(), KeycloakSub = "sub-admin", SyncStatusFromKeycloak = true, SeerrUserId = 7 };
        var adminDisablePlan = InboundSyncPlanner.Plan(new UserSyncInput
        {
            Link = adminOptInLink,
            JellyfinUsername = "francois",
            IsAdministrator = true,
            IsDisabled = false,
            LookupStatus = KeycloakLookupStatus.Found,
            KeycloakUser = new KeycloakUser { Id = "sub-admin", Username = "francois", Enabled = false },
            HasJellyfinRole = false,
            HasSeerrRole = false,
            SeerrEnabled = true
        }, config, now);
        var disableAction = Assert.Single(adminDisablePlan.Actions);
        Assert.Equal(SyncActionKind.Disable, disableAction.Kind); // NO Seerr revoke/delete!

        var adminDeletedInKcPlan = InboundSyncPlanner.Plan(new UserSyncInput
        {
            Link = adminOptInLink,
            JellyfinUsername = "francois",
            IsAdministrator = true,
            IsDisabled = false,
            LookupStatus = KeycloakLookupStatus.UserNotFound,
            IssuerVerified = true,
            DeletionConfirmedByWebhook = true,
            SeerrEnabled = true
        }, config, now);
        var deletedAction = Assert.Single(adminDeletedInKcPlan.Actions);
        Assert.Equal(SyncActionKind.Disable, deletedAction.Kind); // NEVER Delete or ScheduleDelete!

        // 4. UserMutationService enforces break-glass local admin for opted-in admin DisableAsync, and ALWAYS refuses DeleteAsync!
        var admin1 = Seed(UserFactory.Create("francois", keycloakProvider: true, isAdmin: true));
        var backupAdmin = Seed(UserFactory.Create("francoisAdmin", keycloakProvider: false, isAdmin: true));
        await _links.AddAsync(new LinkRecord { JellyfinUserId = admin1.Id, KeycloakSub = "sub-francois", KeycloakUsername = "francois", SyncStatusFromKeycloak = true }, CancellationToken.None);
        var mutations = BuildMutations();
        var expected = new MutationExpectation("sub-francois", _links.GetByJellyfinUserId(admin1.Id)!.Revision);

        // With backupAdmin active: Disable succeeds, Enable restores!
        var disabled = await mutations.DisableAsync(admin1.Id, "role removed", expected, CancellationToken.None);
        Assert.True(disabled.Success, disabled.Message);
        Assert.True(_db[admin1.Id].HasPermission(PermissionKind.IsDisabled));

        var enabled = await mutations.EnableAsync(admin1.Id, "role restored", new MutationExpectation("sub-francois", _links.GetByJellyfinUserId(admin1.Id)!.Revision), CancellationToken.None);
        Assert.True(enabled.Success, enabled.Message);
        Assert.False(_db[admin1.Id].HasPermission(PermissionKind.IsDisabled));

        // DeleteAsync STILL refuses opted-in admin unconditionally!
        var deleted = await mutations.DeleteAsync(admin1.Id, "kc deleted", false, CancellationToken.None);
        Assert.False(deleted.Success);
        Assert.Contains("Administrators are never deleted", deleted.Message, StringComparison.OrdinalIgnoreCase);

        // If backupAdmin is disabled: DisableAsync REFUSES to lock out the last active admin!
        _db[backupAdmin.Id].SetPermission(PermissionKind.IsDisabled, true);
        var refusedLastAdmin = await mutations.DisableAsync(admin1.Id, "role removed", CancellationToken.None);
        Assert.False(refusedLastAdmin.Success);
        Assert.Contains("break-glass", refusedLastAdmin.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(_db[admin1.Id].HasPermission(PermissionKind.IsDisabled));
    }

    // ------------------------------------------------------------------ helpers

    private (KeycloakClientRouter Router, GuardSpiKeycloakAdminClient Guard) BuildGuardRouter(HttpMessageHandler handler)
    {
        var factory = new SingleClientFactory(handler);
        var secrets = new SecretStore(_paths, NullLogger<SecretStore>.Instance, name => name == SecretStore.EnvironmentVariableFor(SecretKind.BridgeClientSecret) ? "bridge-secret" : null);
        var discovery = new OidcDiscoveryService(factory, _time, NullLogger<OidcDiscoveryService>.Instance);
        var tokens = new KeycloakTokenService(factory, discovery, secrets, _time, NullLogger<KeycloakTokenService>.Instance);
        var standard = new StandardKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<StandardKeycloakAdminClient>.Instance);
        var guard = new GuardSpiKeycloakAdminClient(factory, discovery, tokens, _time, NullLogger<GuardSpiKeycloakAdminClient>.Instance);
        var router = new KeycloakClientRouter(standard, guard, tokens, _time, NullLogger<KeycloakClientRouter>.Instance);
        return (router, guard);
    }

    private UserMutationService BuildMutations()
    {
        var seerrHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var secrets = new SecretStore(_paths, NullLogger<SecretStore>.Instance, _ => null);
        var seerrClient = new SeerrSyncClient(new SingleClientFactory(seerrHandler), secrets, NullLogger<SeerrSyncClient>.Instance);
        var sessions = new Mock<ISessionManager>();
        sessions.SetupGet(s => s.Sessions).Returns(Array.Empty<SessionInfo>());
        var devices = new Mock<IDeviceManager>();
        devices.Setup(d => d.GetDevices(It.IsAny<DeviceQuery>())).Returns(new QueryResult<Device>(Array.Empty<Device>()));
        return new UserMutationService(
            _users.Object,
            sessions.Object,
            devices.Object,
            _links,
            new PerUserLockRegistry(),
            new SyncSuppressionRegistry(_time),
            _audit,
            seerrClient,
            _state,
            _paths,
            NullLogger<UserMutationService>.Instance);
    }

    private User Seed(User user, string? password = "$PBKDF2-SHA512$iterations=210000$0102030405060708090A0B0C0D0E0F10$0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20")
    {
        user.Password = password;
        _db[user.Id] = Copy(user);
        return user;
    }

    private static User Copy(User source)
    {
        var copy = new User(source.Username, source.AuthenticationProviderId, source.PasswordResetProviderId)
        {
            Id = source.Id,
            Password = source.Password
        };
        copy.SetPermission(PermissionKind.IsAdministrator, source.HasPermission(PermissionKind.IsAdministrator));
        copy.SetPermission(PermissionKind.IsDisabled, source.HasPermission(PermissionKind.IsDisabled));
        return copy;
    }

    private static string FakeBridgeJwt()
    {
        static string B64(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return B64("""{"alg":"RS256"}""") + "." + B64("""{"sub":"bridge-sub","azp":"jellyfin-bridge","resource_access":{}}""") + ".sig";
    }

    private static HttpResponseMessage JsonResponse(JsonNode node, HttpStatusCode status = HttpStatusCode.OK)
        => new(status) { Content = new StringContent(node.ToJsonString(), Encoding.UTF8, "application/json") };

    private static JsonObject HealthFixture(string[] capabilities) => new()
    {
        ["status"] = "ok",
        ["version"] = "1.0.0",
        ["realm"] = "media",
        ["realmId"] = "realm-media-id",
        ["clientId"] = "jellyfin-bridge",
        ["managedGroup"] = "jellyfin-managed",
        ["managedGroupExists"] = true,
        ["allowedRoles"] = new JsonArray("jellyfin-user", "seerr-user"),
        ["allowedGroups"] = new JsonArray("/jellyfin-managed"),
        ["webhookConfigured"] = true,
        ["listenerEnabled"] = true,
        ["adminEventsEnabled"] = true,
        ["capabilities"] = new JsonArray(capabilities.Select(c => (JsonNode)JsonValue.Create(c)!).ToArray())
    };

    private static JsonObject UserFixture(
        string sub,
        string username,
        bool eligible,
        string[] roles,
        string[]? refusalReasons = null,
        string? passwordSetup = null)
    {
        var obj = new JsonObject
        {
            ["sub"] = sub,
            ["username"] = username,
            ["email"] = username + "@example.com",
            ["enabled"] = true,
            ["emailVerified"] = false,
            ["federated"] = false,
            ["requiredActions"] = new JsonArray(),
            ["inManagedGroup"] = eligible,
            ["groups"] = eligible ? new JsonArray("/jellyfin-managed") : new JsonArray(),
            ["effectiveRealmRoles"] = new JsonArray(roles.Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
            ["effectiveClientRoles"] = new JsonArray(),
            ["eligibleForJellyfinMutation"] = eligible,
            ["refusalReasons"] = new JsonArray((refusalReasons ?? Array.Empty<string>()).Select(r => (JsonNode)JsonValue.Create(r)!).ToArray())
        };
        if (passwordSetup is not null)
        {
            obj["passwordSetup"] = passwordSetup;
        }

        return obj;
    }
}
