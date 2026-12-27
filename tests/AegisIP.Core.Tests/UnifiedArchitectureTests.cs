using System.Net;
using System.Security.Cryptography;
using AegisIP.Core.Models;
using AegisIP.Core.Platform;
using AegisIP.Core.Scoring;
using AegisIP.Core.Time;
using AegisIP.Storage;

namespace AegisIP.Core.Tests;

public sealed class UnifiedArchitectureTests
{
    [Fact]
    public void NoisyOrScorer_ComputesExactProbabilityAndRejectsInvalidWeights()
    {
        Assert.Equal(0.58, NoisyOrScorer.Combine(new[] { 0.3, 0.4 }), 4);
        Assert.Equal(0.8894, NoisyOrScorer.Combine(new[] { 0.65, 0.55, 0.22, 0.10 }), 4);

        Assert.Throws<ArgumentOutOfRangeException>(() => NoisyOrScorer.Combine(new[] { double.NaN }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NoisyOrScorer.Combine(new[] { double.PositiveInfinity }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NoisyOrScorer.Combine(new[] { -0.1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NoisyOrScorer.Combine(new[] { 1.2 }));
    }

    [Fact]
    public void IpNormalizer_DetectsCgnatAndDeescalatesPort80()
    {
        Assert.True(IpNormalizer.IsCgnat(IPAddress.Parse("100.64.12.5")));
        Assert.False(IpNormalizer.IsCgnat(IPAddress.Parse("192.168.1.10")));
        Assert.Equal("192.168.1.0/24", IpNormalizer.GetPrefix(IPAddress.Parse("192.168.1.10")));
        Assert.Equal("2001:0db8:85a3:0000::/64", IpNormalizer.GetPrefix(IPAddress.Parse("2001:db8:85a3::8a2e:370:7334")));

        Assert.True(IpNormalizer.GetCalibratedPortSensitivity(80) < IpNormalizer.GetCalibratedPortSensitivity(23));
    }

    [Fact]
    public void ReplayCalibrator_ComputesTransitionsAndEvidenceRefs()
    {
        var events = new List<HistoricalEventRecord>
        {
            new(1, "192.168.1.20", new[] { 0.25 }, DecisionAction.Monitor, EventLabel.Legit),
            new(2, "91.108.4.5", new[] { 0.28 }, DecisionAction.Monitor, EventLabel.Attack),
        };

        var report = ReplayCalibrator.Simulate(events, candidateAlertThreshold: 0.20, candidateBlockThreshold: 0.70);

        Assert.Equal(2, report.TotalEvents);
        Assert.Equal(2, report.ChangedCount);
        Assert.Equal(1, report.LegitEscalated);
        Assert.Equal(1, report.AttackCaught);
        Assert.Equal(new long[] { 1, 2 }, report.EvidenceRefs);
    }

    [Theory]
    [InlineData(19043, false)]
    [InlineData(19044, true)]
    [InlineData(19045, true)]
    [InlineData(22000, false)]
    [InlineData(22621, true)]
    [InlineData(26100, true)]
    public void WindowsBuildSupport_EnforcesWindows10And11MinimumBuilds(int build, bool expected)
    {
        Assert.Equal(expected, WindowsBuildSupport.IsSupported(new Version(10, 0, build)));
    }

    [Fact]
    public void PolicyRulesetIntegrity_UsesReviewedHashAndDetectsChangedDefaults()
    {
        var defaults = new PolicyConfig();
        Assert.Equal(PolicyRulesetIntegrity.ExpectedHash, PolicyRulesetIntegrity.ComputeHash(defaults));
        PolicyRulesetIntegrity.EnsureDefaultRulesetIntegrity();
        Assert.NotEqual(
            PolicyRulesetIntegrity.ExpectedHash,
            PolicyRulesetIntegrity.ComputeHash(defaults with { HardRulePortScanThreshold = 21 }));
    }

    [Fact]
    public void MonotonicDeadline_ExpiresOnlyAfterElapsedMonotonicDuration()
    {
        var clock = new FakeClock();
        MonotonicDeadline deadline = MonotonicDeadline.Start(clock, TimeSpan.FromMinutes(5));

        clock.Advance(TimeSpan.FromMinutes(4).Add(TimeSpan.FromSeconds(59)));
        Assert.False(deadline.IsExpired(clock));
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(deadline.IsExpired(clock));
    }

    [Fact]
    public void MonotonicDeadline_RestoreUsesRemainingPersistedWallClockTtlOnce()
    {
        var clock = new FakeClock { Now = TimeSpan.FromHours(2) };
        DateTimeOffset createdAtUtc = DateTimeOffset.Parse("2026-12-26T23:50:00Z");
        DateTimeOffset nowUtc = DateTimeOffset.Parse("2026-12-27T00:00:00Z");
        MonotonicDeadline deadline = MonotonicDeadline.Restore(
            clock,
            nowUtc,
            createdAtUtc,
            nowUtc.AddMinutes(10));

        clock.Advance(TimeSpan.FromMinutes(9));
        Assert.False(deadline.IsExpired(clock));
        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True(deadline.IsExpired(clock));
    }

    [Fact]
    public void MonotonicDeadline_RestoreCapsRemainingTimeToOriginalTtlAfterClockRollback()
    {
        var clock = new FakeClock();
        DateTimeOffset createdAtUtc = DateTimeOffset.Parse("2026-12-27T00:00:00Z");
        DateTimeOffset nowUtc = createdAtUtc.AddDays(-1);
        MonotonicDeadline deadline = MonotonicDeadline.Restore(
            clock,
            nowUtc,
            createdAtUtc,
            createdAtUtc.AddMinutes(10));

        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.True(deadline.IsExpired(clock));
    }

    [Fact]
    public void AtomicLedgerStore_EnforcesFirstRunAdminAndDetectsHmacTampering()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_test_{Guid.NewGuid():N}.sqlite");
        try
        {
            byte[] testKey = RandomNumberGenerator.GetBytes(32);
            using (var store = new AtomicLedgerStore(dbFile, testKey))
            {
                Assert.False(store.HasAdminAccount());
                store.CreateAdminAccount("nidal", "StrongPass!2026");
                Assert.True(store.HasAdminAccount());
                Assert.True(store.VerifyAdminPassword("nidal", "StrongPass!2026"));
                Assert.False(store.VerifyAdminPassword("nidal", "WrongPass"));

                long evId = store.RecordEventAndAudit("185.220.101.1", "curl", 23, new[] { 0.85 }, 0.85, DecisionAction.TempBlock, "Telnet probe");
                store.LabelEvent(evId, EventLabel.Attack, "nidal");
                Assert.True(store.VerifyChain());
            }

            // Tamper directly with audit_chain in SQLite
            using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={dbFile};"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "UPDATE audit_chain SET action = 'TAMPERED' WHERE id = 1;";
                cmd.ExecuteNonQuery();
            }

            using (var store2 = new AtomicLedgerStore(dbFile, testKey))
            {
                Assert.False(store2.VerifyChain());
            }
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var ext in new[] { "", "-wal", "-shm" })
            {
                string f = dbFile + ext;
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_EnforcesUserPermissionsAndAuditsAdminChanges()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_rbac_{Guid.NewGuid():N}.sqlite");
        try
        {
            using var store = new AtomicLedgerStore(dbFile, RandomNumberGenerator.GetBytes(32));
            store.CreateAdminAccount("admin", "StrongPass!2026");
            Assert.Throws<InvalidOperationException>(() =>
                store.CreateAdminAccount("second-admin", "SecondPass!2026"));
            store.CreateUserAccount("admin", "analyst", "AnalystPass!2026", UserPermissions.ViewDashboard);

            var analyst = store.Authenticate("analyst", "AnalystPass!2026");
            Assert.NotNull(analyst);
            Assert.Equal(UserRole.User, analyst.Role);
            Assert.True(analyst.HasPermission(UserPermissions.ViewDashboard));
            Assert.False(analyst.HasPermission(UserPermissions.ManagePolicy));
            Assert.False(store.VerifyAdminPassword("analyst", "AnalystPass!2026"));
            Assert.Throws<UnauthorizedAccessException>(() =>
                store.CreateUserAccount("analyst", "other", "OtherPass!2026", UserPermissions.None));
            Assert.Throws<UnauthorizedAccessException>(() =>
                store.SetPolicyThresholds("analyst", 40, 70, "S-1-5-21-test", 1234));

            long eventId = store.RecordEventAndAudit(
                "203.0.113.8", "test-process", 443, new[] { 0.2 }, 0.2,
                DecisionAction.Monitor, "test event");
            Assert.Throws<UnauthorizedAccessException>(() =>
                store.LabelEvent(eventId, EventLabel.Legit, "analyst"));

            store.UpdateUserPermissions("admin", "analyst",
                UserPermissions.ViewDashboard | UserPermissions.ManageEvents);
            Assert.True(store.HasPermission("analyst", UserPermissions.ManageEvents));
            store.LabelEvent(eventId, EventLabel.Legit, "analyst", "S-1-5-21-test", 1234);
            Assert.Throws<InvalidOperationException>(() =>
                store.UpdateUserPermissions("admin", "admin", UserPermissions.None));
            Assert.Throws<UnauthorizedAccessException>(() =>
                store.SetDryRunMode("analyst", false, "S-1-5-21-test", 1234));
            store.SetDryRunMode("admin", false, "S-1-5-21-admin", 4321);
            store.SetPolicyThresholds("admin", 45, 80, "S-1-5-21-admin", 4321);
            Assert.Equal(new StoredPolicySettings(false, 45, 80), store.GetPolicySettings());
            Assert.True(store.VerifyChain());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var ext in new[] { "", "-wal", "-shm" })
            {
                string f = dbFile + ext;
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_MigratesExistingAdminAccountsAsAdministrators()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_migration_{Guid.NewGuid():N}.sqlite");
        try
        {
            using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={dbFile};"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                        CREATE TABLE admin_accounts (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            username TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL,
                            created_at TEXT NOT NULL
                        );
                        INSERT INTO admin_accounts (username, password_hash, created_at)
                        VALUES ('legacy-admin', 'legacy-hash', '2025-01-01T00:00:00Z');
                        """;
                cmd.ExecuteNonQuery();
            }

            using var store = new AtomicLedgerStore(dbFile, RandomNumberGenerator.GetBytes(32));
            var account = Assert.Single(store.GetAccounts());
            Assert.Equal("legacy-admin", account.Username);
            Assert.Equal(UserRole.Admin, account.Role);
            Assert.True(account.HasPermission(UserPermissions.ManageFirewall));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var ext in new[] { "", "-wal", "-shm" })
            {
                string f = dbFile + ext;
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_PersistsServicePolicyAcrossRestart()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_policy_{Guid.NewGuid():N}.sqlite");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            using (var store = new AtomicLedgerStore(dbFile, key))
            {
                store.CreateAdminAccount("admin", "StrongPass!2026");
                store.SetDryRunMode("admin", true, "S-1-5-21-admin", 4321);
                store.SetPolicyThresholds("admin", 35, 75, "S-1-5-21-admin", 4321);
            }

            using var restartedStore = new AtomicLedgerStore(dbFile, key);
            Assert.Equal(new StoredPolicySettings(true, 35, 75), restartedStore.GetPolicySettings());
            Assert.True(restartedStore.VerifyChain());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var ext in new[] { "", "-wal", "-shm" })
            {
                string f = dbFile + ext;
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_UsesWalAndCheckpointsCommittedData()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_wal_{Guid.NewGuid():N}.sqlite");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            using (var store = new AtomicLedgerStore(dbFile, key))
            {
                store.CreateAdminAccount("admin", "StrongPass!2026");
                store.RecordEventAndAudit(
                    "203.0.113.10", "test-process", 443, new[] { 0.2 }, 0.2,
                    DecisionAction.Monitor, "WAL checkpoint test");
                store.CheckpointWal();
                Assert.True(store.VerifyChain());
            }

            using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                       new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                       {
                           DataSource = dbFile,
                           Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadOnly,
                           Pooling = false
                       }.ToString()))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = "PRAGMA journal_mode;";
                Assert.Equal("wal", command.ExecuteScalar()?.ToString());
                command.CommandText = "PRAGMA quick_check;";
                Assert.Equal("ok", command.ExecuteScalar()?.ToString());
            }

            using var reopened = new AtomicLedgerStore(dbFile, key);
            Assert.Single(reopened.GetHistoricalEvents());
            Assert.True(reopened.VerifyChain());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var suffix in new[] { "", "-wal", "-shm", ".dpapi.key" })
            {
                string file = dbFile + suffix;
                if (File.Exists(file)) File.Delete(file);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_RefusesToCreateReplacementKeyForExistingDatabase()
    {
        if (!OperatingSystem.IsWindows())
            return;

        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_missing_key_{Guid.NewGuid():N}.sqlite");
        try
        {
            using (var store = new AtomicLedgerStore(dbFile, RandomNumberGenerator.GetBytes(32)))
                store.CreateAdminAccount("admin", "StrongPass!2026");

            Assert.Throws<CryptographicException>(() => new AtomicLedgerStore(dbFile));
            Assert.False(File.Exists(dbFile + ".dpapi.key"));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var suffix in new[] { "", "-wal", "-shm", ".dpapi.key" })
            {
                string file = dbFile + suffix;
                if (File.Exists(file)) File.Delete(file);
            }
        }
    }

    [Fact]
    public void AtomicLedgerStore_PersistsFirewallBlocksAndCircuitBreakerAcrossRestart()
    {
        string dbFile = Path.Combine(Path.GetTempPath(), $"aegis_firewall_{Guid.NewGuid():N}.sqlite");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            DateTimeOffset createdAt = DateTimeOffset.UtcNow;
            long firstEventId;
            long secondEventId;
            using (var store = new AtomicLedgerStore(dbFile, key))
            {
                store.CreateAdminAccount("admin", "StrongPass!2026");
                firstEventId = store.RecordEventAndAudit(
                    "203.0.113.8", "test-process", 443, new[] { 0.9 }, 0.9,
                    DecisionAction.TempBlock, "first test block");
                secondEventId = store.RecordEventAndAudit(
                    "203.0.113.9", "test-process", 443, new[] { 0.9 }, 0.9,
                    DecisionAction.TempBlock, "second test block");

                Assert.Equal(
                    FirewallBlockRegistrationResult.Registered,
                    store.RegisterFirewallBlock(
                        "203.0.113.8", "AegisIP_TTL_Block_CB007108", firstEventId,
                        createdAt, createdAt.AddMinutes(5), "test", 1, 50));
                Assert.Equal(
                    FirewallBlockRegistrationResult.RateLimited,
                    store.RegisterFirewallBlock(
                        "203.0.113.9", "AegisIP_TTL_Block_CB007109", secondEventId,
                        createdAt.AddSeconds(1), createdAt.AddMinutes(5), "test", 1, 50));
                Assert.True(store.IsFirewallCircuitBreakerTripped(createdAt.AddSeconds(2)));
            }

            using var restartedStore = new AtomicLedgerStore(dbFile, key);
            StoredFirewallBlock block = Assert.Single(restartedStore.GetFirewallBlocks());
            Assert.Equal("203.0.113.8", block.RemoteIp);
            Assert.Equal(firstEventId, block.EventId);
            Assert.Equal("Pending", block.State);
            Assert.True(restartedStore.IsFirewallCircuitBreakerTripped(createdAt.AddSeconds(2)));
            Assert.True(restartedStore.VerifyChain());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            foreach (var ext in new[] { "", "-wal", "-shm" })
            {
                string file = dbFile + ext;
                if (File.Exists(file)) File.Delete(file);
            }
        }
    }
}
