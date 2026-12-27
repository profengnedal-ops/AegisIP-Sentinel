using System.Runtime.Versioning;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisIP.Core.Models;
using AegisIP.Core.Scoring;
using Microsoft.Data.Sqlite;

namespace AegisIP.Storage;

public sealed record StoredPolicySettings(bool DryRun, double AlertThreshold, double BlockThreshold);
public sealed record StoredFirewallBlock(
    string RemoteIp,
    string RuleName,
    long EventId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string Reason,
    string State);

public enum FirewallBlockRegistrationResult
{
    Registered,
    RateLimited,
    ActiveBlockLimitReached
}

/// <summary>
/// Atomic SQLite WAL ledger with BEGIN IMMEDIATE transactions,
/// DPAPI-protected HMAC-SHA256 audit chain, HeadMac anchor, and First-Run admin auth.
/// </summary>
// [Draft / Needs Local Verification] DPAPI and ACL behavior still require restricted-account VM testing.
public sealed class AtomicLedgerStore : IDisposable
{
    private readonly SqliteConnection _conn;
    private readonly byte[] _hmacKey;
    private readonly object _writeLock = new();
    private bool _disposed;

    public AtomicLedgerStore(string dbPath, byte[]? explicitHmacKey = null)
    {
        if (dbPath != ":memory:")
        {
            string? dir = Path.GetDirectoryName(dbPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        }

        _hmacKey = explicitHmacKey is null
            ? LoadOrCreateDpapiKey(dbPath)
            : (byte[])explicitHmacKey.Clone();
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 10
        };
        _conn = new SqliteConnection(connectionString.ToString());
        try
        {
            _conn.Open();

            using (var journalMode = _conn.CreateCommand())
            {
                journalMode.CommandText = "PRAGMA journal_mode=WAL;";
                string? mode = journalMode.ExecuteScalar()?.ToString();
                if (dbPath != ":memory:" &&
                    !string.Equals(mode, "wal", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"SQLite WAL mode could not be enabled; returned journal mode '{mode}'.");
                }
            }

            using var pragma = _conn.CreateCommand();
            pragma.CommandText = """
                PRAGMA synchronous=FULL;
                PRAGMA foreign_keys=ON;
                PRAGMA busy_timeout=10000;
                PRAGMA wal_autocheckpoint=1000;
                """;
            pragma.ExecuteNonQuery();

            Migrate();
        }
        catch
        {
            _conn.Dispose();
            CryptographicOperations.ZeroMemory(_hmacKey);
            throw;
        }
    }

    private void Migrate()
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS admin_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Admin',
                permissions INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_utc TEXT NOT NULL,
                remote_ip TEXT NOT NULL,
                process_name TEXT NOT NULL,
                remote_port INTEGER NOT NULL,
                signal_weights_json TEXT NOT NULL,
                risk_score REAL NOT NULL,
                action TEXT NOT NULL,
                reason TEXT NOT NULL,
                label INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS audit_chain (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_utc TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_mac TEXT NOT NULL,
                mac TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ledger_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS firewall_blocks (
                remote_ip TEXT PRIMARY KEY,
                rule_name TEXT NOT NULL UNIQUE,
                event_id INTEGER NOT NULL REFERENCES security_events(id),
                created_at_utc TEXT NOT NULL,
                expires_at_utc TEXT NOT NULL,
                reason TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('Pending', 'Active'))
            );

            CREATE TABLE IF NOT EXISTS firewall_action_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_firewall_action_history_ts
                ON firewall_action_history(ts_utc);
            """;
        cmd.ExecuteNonQuery();

        EnsureColumn("admin_accounts", "role", "TEXT NOT NULL DEFAULT 'Admin'");
        EnsureColumn("admin_accounts", "permissions", "INTEGER NOT NULL DEFAULT 0");
    }

    private void EnsureColumn(string table, string column, string definition)
    {
        bool exists = false;
        using (var cmd = _conn.CreateCommand())
        {
            cmd.CommandText = $"PRAGMA table_info({table});";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                {
                    exists = true;
                    break;
                }
            }
        }

        if (exists) return;
        using var alter = _conn.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {definition};";
        alter.ExecuteNonQuery();
    }

    private static byte[] LoadOrCreateDpapiKey(string dbPath)
    {
        if (dbPath == ":memory:" || !OperatingSystem.IsWindows())
            return RandomNumberGenerator.GetBytes(32);

        string keyPath = dbPath + ".dpapi.key";
        if (File.Exists(keyPath))
        {
            byte[] encrypted = File.ReadAllBytes(keyPath);
            try
            {
                return UnprotectWindows(encrypted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encrypted);
            }
        }

        if (File.Exists(dbPath))
            throw new CryptographicException("The audit key is missing; refusing to initialize an existing ledger with a new key.");

        byte[] fresh = RandomNumberGenerator.GetBytes(32);
        byte[] protectedBytes = ProtectWindows(fresh);
        string temporaryKeyPath = keyPath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(temporaryKeyPath, protectedBytes);
            try
            {
                File.Move(temporaryKeyPath, keyPath);
                return fresh;
            }
            catch (IOException) when (File.Exists(keyPath))
            {
                CryptographicOperations.ZeroMemory(fresh);
                byte[] existingProtectedKey = File.ReadAllBytes(keyPath);
                try
                {
                    return UnprotectWindows(existingProtectedKey);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(existingProtectedKey);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
            if (File.Exists(temporaryKeyPath))
                File.Delete(temporaryKeyPath);
        }
    }

    [SupportedOSPlatform("windows")]
    private static byte[] ProtectWindows(byte[] raw) =>
        ProtectedData.Protect(raw, null, DataProtectionScope.LocalMachine);

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] enc) =>
        ProtectedData.Unprotect(enc, null, DataProtectionScope.LocalMachine);

    public bool HasAdminAccount()
    {
        lock (_writeLock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM admin_accounts WHERE role = $role;";
            cmd.Parameters.AddWithValue("$role", UserRole.Admin.ToString());
            long count = (long)(cmd.ExecuteScalar() ?? 0L);
            return count > 0;
        }
    }

    public void CreateAdminAccount(
        string username,
        string password,
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password) || password.Length < 8)
            throw new ArgumentException("Username required and password must be at least 8 characters.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 120_000, HashAlgorithmName.SHA256, 32);
        string encoded = $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";

        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using (var countCmd = _conn.CreateCommand())
            {
                countCmd.Transaction = tx;
                countCmd.CommandText = "SELECT COUNT(*) FROM admin_accounts WHERE role = $role;";
                countCmd.Parameters.AddWithValue("$role", UserRole.Admin.ToString());
                if ((long)(countCmd.ExecuteScalar() ?? 0L) != 0)
                    throw new InvalidOperationException("An administrator account has already been initialized.");
            }

            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO admin_accounts (username, password_hash, created_at, role, permissions) VALUES ($u, $h, $ts, $role, $permissions);";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            cmd.Parameters.AddWithValue("$h", encoded);
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$role", UserRole.Admin.ToString());
            cmd.Parameters.AddWithValue("$permissions", (int)UserPermissions.None);
            cmd.ExecuteNonQuery();
            AppendAuditInternal(tx, username.Trim(), "FIRST_RUN_ADMIN_CREATED", username.Trim(), new
            {
                windowsSid = actorWindowsSid,
                processId = actorProcessId
            });
            tx.Commit();
        }
    }

    public bool VerifyAdminPassword(string username, string password)
    {
        return Authenticate(username, password)?.Role == UserRole.Admin;
    }

    public UserAccount? Authenticate(string username, string password)
    {
        lock (_writeLock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT password_hash, role, permissions FROM admin_accounts WHERE username = $u;";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return null;

            string stored = reader.GetString(0);
            string[] parts = stored.Split(':');
            if (parts.Length != 2) return null;

            byte[] salt = Convert.FromBase64String(parts[0]);
            byte[] expected = Convert.FromBase64String(parts[1]);
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, 120_000, HashAlgorithmName.SHA256, 32);
            if (!CryptographicOperations.FixedTimeEquals(expected, actual))
                return null;

            if (!Enum.TryParse(reader.GetString(1), out UserRole role))
                throw new InvalidDataException("The stored account role is invalid.");

            return new UserAccount(username.Trim(), role, (UserPermissions)reader.GetInt32(2));
        }
    }

    public IReadOnlyList<UserAccount> GetAccounts()
    {
        lock (_writeLock)
        {
            var accounts = new List<UserAccount>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT username, role, permissions FROM admin_accounts ORDER BY username;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (!Enum.TryParse(reader.GetString(1), out UserRole role))
                    throw new InvalidDataException("The stored account role is invalid.");

                accounts.Add(new UserAccount(
                    reader.GetString(0),
                    role,
                    (UserPermissions)reader.GetInt32(2)));
            }

            return accounts;
        }
    }

    public UserAccount? GetAccount(string username)
    {
        lock (_writeLock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT role, permissions FROM admin_accounts WHERE username = $u;";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return null;
            if (!Enum.TryParse(reader.GetString(0), out UserRole role))
                throw new InvalidDataException("The stored account role is invalid.");
            return new UserAccount(username.Trim(), role, (UserPermissions)reader.GetInt32(1));
        }
    }

    public StoredPolicySettings GetPolicySettings()
    {
        lock (_writeLock)
        {
            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT key, value FROM ledger_meta
                WHERE key IN ('dry_run_enabled', 'alert_threshold', 'block_threshold');
                """;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                values[reader.GetString(0)] = reader.GetString(1);

            bool dryRun = !values.TryGetValue("dry_run_enabled", out string? dryRunValue)
                ? true
                : bool.TryParse(dryRunValue, out bool parsedDryRun)
                    ? parsedDryRun
                    : throw new InvalidDataException("The stored Dry-Run setting is invalid.");
            double alert = ReadThreshold(values, "alert_threshold", 40.0);
            double block = ReadThreshold(values, "block_threshold", 70.0);
            if (alert <= 0 || alert >= block || block > 100.0)
                throw new InvalidDataException("The stored policy thresholds are invalid.");

            return new StoredPolicySettings(dryRun, alert, block);
        }
    }

    public void SetDryRunMode(
        string actor,
        bool enabled,
        string windowsSid,
        int processId)
    {
        EnsurePermission(actor, UserPermissions.ManageFirewall);
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            UpsertMeta(tx, "dry_run_enabled", enabled.ToString());
            AppendAuditInternal(tx, actor, "SET_DRY_RUN_MODE", "firewall", new
            {
                dryRun = enabled,
                windowsSid,
                processId
            });
            tx.Commit();
        }
    }

    public void SetPolicyThresholds(
        string actor,
        double alertThreshold,
        double blockThreshold,
        string windowsSid,
        int processId)
    {
        EnsurePermission(actor, UserPermissions.ManagePolicy);
        if (!double.IsFinite(alertThreshold) || !double.IsFinite(blockThreshold) ||
            alertThreshold <= 0 || alertThreshold >= blockThreshold || blockThreshold > 100.0)
        {
            throw new ArgumentOutOfRangeException(nameof(alertThreshold), "Thresholds must satisfy 0 < alert < block <= 100.");
        }

        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            UpsertMeta(tx, "alert_threshold", alertThreshold.ToString("R", System.Globalization.CultureInfo.InvariantCulture));
            UpsertMeta(tx, "block_threshold", blockThreshold.ToString("R", System.Globalization.CultureInfo.InvariantCulture));
            AppendAuditInternal(tx, actor, "APPLY_CALIBRATED_THRESHOLDS", "policy", new
            {
                alertThreshold,
                blockThreshold,
                windowsSid,
                processId
            });
            tx.Commit();
        }
    }

    public FirewallBlockRegistrationResult RegisterFirewallBlock(
        string remoteIp,
        string ruleName,
        long eventId,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc,
        string reason,
        int maxBlocksPerMinute,
        int maxActiveBlocks)
    {
        if (string.IsNullOrWhiteSpace(remoteIp) || string.IsNullOrWhiteSpace(ruleName) ||
            eventId <= 0 || expiresAtUtc <= createdAtUtc ||
            maxBlocksPerMinute < 1 || maxActiveBlocks < 1)
        {
            throw new ArgumentException("The persisted firewall block request is invalid.");
        }

        string now = createdAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        string expiry = expiresAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using (var circuitCmd = _conn.CreateCommand())
            {
                circuitCmd.Transaction = tx;
                circuitCmd.CommandText = "SELECT value FROM ledger_meta WHERE key = 'firewall_circuit_open_until_utc';";
                string? openUntilValue = circuitCmd.ExecuteScalar() as string;
                if (openUntilValue is not null)
                {
                    DateTimeOffset openUntil = ParseStoredTimestamp(openUntilValue, "firewall circuit window");
                    if (openUntil > createdAtUtc)
                    {
                        tx.Commit();
                        return FirewallBlockRegistrationResult.RateLimited;
                    }

                    using var clearCircuit = _conn.CreateCommand();
                    clearCircuit.Transaction = tx;
                    clearCircuit.CommandText = "DELETE FROM ledger_meta WHERE key = 'firewall_circuit_open_until_utc';";
                    clearCircuit.ExecuteNonQuery();
                }
            }

            string cutoff = createdAtUtc.AddMinutes(-1).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            using (var prune = _conn.CreateCommand())
            {
                prune.Transaction = tx;
                prune.CommandText = "DELETE FROM firewall_action_history WHERE ts_utc < $cutoff;";
                prune.Parameters.AddWithValue("$cutoff",
                    createdAtUtc.AddHours(-1).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                prune.ExecuteNonQuery();
            }

            using (var countActions = _conn.CreateCommand())
            {
                countActions.Transaction = tx;
                countActions.CommandText = "SELECT COUNT(*) FROM firewall_action_history WHERE ts_utc > $cutoff;";
                countActions.Parameters.AddWithValue("$cutoff", cutoff);
                int recentActions = Convert.ToInt32(countActions.ExecuteScalar(), CultureInfo.InvariantCulture);
                if (recentActions >= maxBlocksPerMinute)
                {
                    UpsertMeta(tx, "firewall_circuit_open_until_utc",
                        createdAtUtc.AddMinutes(1).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                    AppendAuditInternal(tx, "policy_gate", "FIREWALL_CIRCUIT_BREAKER_TRIPPED", "firewall", new
                    {
                        maxBlocksPerMinute,
                        openUntilUtc = createdAtUtc.AddMinutes(1),
                        remoteIp
                    });
                    tx.Commit();
                    return FirewallBlockRegistrationResult.RateLimited;
                }
            }

            bool alreadyRegistered;
            using (var existing = _conn.CreateCommand())
            {
                existing.Transaction = tx;
                existing.CommandText = "SELECT EXISTS(SELECT 1 FROM firewall_blocks WHERE remote_ip = $ip);";
                existing.Parameters.AddWithValue("$ip", remoteIp);
                alreadyRegistered = Convert.ToInt32(existing.ExecuteScalar(), CultureInfo.InvariantCulture) == 1;
            }

            if (!alreadyRegistered)
            {
                using var activeCount = _conn.CreateCommand();
                activeCount.Transaction = tx;
                activeCount.CommandText = "SELECT COUNT(*) FROM firewall_blocks WHERE expires_at_utc > $now;";
                activeCount.Parameters.AddWithValue("$now", now);
                if (Convert.ToInt32(activeCount.ExecuteScalar(), CultureInfo.InvariantCulture) >= maxActiveBlocks)
                {
                    AppendAuditInternal(tx, "policy_gate", "FIREWALL_ACTIVE_BLOCK_LIMIT_REACHED", remoteIp, new
                    {
                        maxActiveBlocks,
                        eventId
                    });
                    tx.Commit();
                    return FirewallBlockRegistrationResult.ActiveBlockLimitReached;
                }
            }

            using (var recordAction = _conn.CreateCommand())
            {
                recordAction.Transaction = tx;
                recordAction.CommandText = "INSERT INTO firewall_action_history (ts_utc) VALUES ($ts);";
                recordAction.Parameters.AddWithValue("$ts", now);
                recordAction.ExecuteNonQuery();
            }

            using (var upsertBlock = _conn.CreateCommand())
            {
                upsertBlock.Transaction = tx;
                upsertBlock.CommandText = """
                    INSERT INTO firewall_blocks (
                        remote_ip, rule_name, event_id, created_at_utc, expires_at_utc, reason, state)
                    VALUES ($ip, $rule, $event, $created, $expires, $reason, 'Pending')
                    ON CONFLICT(remote_ip) DO UPDATE SET
                        rule_name = excluded.rule_name,
                        event_id = excluded.event_id,
                        created_at_utc = excluded.created_at_utc,
                        expires_at_utc = excluded.expires_at_utc,
                        reason = excluded.reason,
                        state = 'Pending';
                    """;
                upsertBlock.Parameters.AddWithValue("$ip", remoteIp);
                upsertBlock.Parameters.AddWithValue("$rule", ruleName);
                upsertBlock.Parameters.AddWithValue("$event", eventId);
                upsertBlock.Parameters.AddWithValue("$created", now);
                upsertBlock.Parameters.AddWithValue("$expires", expiry);
                upsertBlock.Parameters.AddWithValue("$reason", reason);
                upsertBlock.ExecuteNonQuery();
            }

            AppendAuditInternal(tx, "policy_gate", "FIREWALL_BLOCK_PENDING", remoteIp, new
            {
                ruleName,
                eventId,
                createdAtUtc,
                expiresAtUtc,
                reason
            });
            tx.Commit();
            return FirewallBlockRegistrationResult.Registered;
        }
    }

    public IReadOnlyList<StoredFirewallBlock> GetFirewallBlocks()
    {
        lock (_writeLock)
        {
            var blocks = new List<StoredFirewallBlock>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT remote_ip, rule_name, event_id, created_at_utc, expires_at_utc, reason, state
                FROM firewall_blocks ORDER BY created_at_utc;
                """;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                blocks.Add(new StoredFirewallBlock(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetInt64(2),
                    ParseStoredTimestamp(reader.GetString(3), "firewall block creation time"),
                    ParseStoredTimestamp(reader.GetString(4), "firewall block expiration time"),
                    reader.GetString(5),
                    reader.GetString(6)));
            }

            return blocks;
        }
    }

    public bool IsFirewallCircuitBreakerTripped(DateTimeOffset nowUtc)
    {
        lock (_writeLock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT value FROM ledger_meta WHERE key = 'firewall_circuit_open_until_utc';";
            string? value = cmd.ExecuteScalar() as string;
            return value is not null && ParseStoredTimestamp(value, "firewall circuit window") > nowUtc;
        }
    }

    public void MarkFirewallBlockActive(string remoteIp, bool restored)
    {
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using var update = _conn.CreateCommand();
            update.Transaction = tx;
            update.CommandText = """
                UPDATE firewall_blocks SET state = 'Active'
                WHERE remote_ip = $ip AND state <> 'Active';
                """;
            update.Parameters.AddWithValue("$ip", remoteIp);
            if (update.ExecuteNonQuery() > 0 || restored)
            {
                AppendAuditInternal(tx, "firewall_reconciler",
                    restored ? "FIREWALL_BLOCK_RESTORED" : "FIREWALL_BLOCK_ACTIVE",
                    remoteIp, new { restored });
            }
            tx.Commit();
        }
    }

    public void RemovePersistedFirewallBlock(
        string remoteIp,
        string action,
        string actor,
        string? windowsSid = null,
        int? processId = null)
    {
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using var delete = _conn.CreateCommand();
            delete.Transaction = tx;
            delete.CommandText = "DELETE FROM firewall_blocks WHERE remote_ip = $ip;";
            delete.Parameters.AddWithValue("$ip", remoteIp);
            if (delete.ExecuteNonQuery() > 0)
            {
                AppendAuditInternal(tx, actor, action, remoteIp, new
                {
                    windowsSid,
                    processId
                });
            }
            tx.Commit();
        }
    }

    public void ClearPersistedFirewallBlocks(
        string actor,
        string? windowsSid = null,
        int? processId = null)
    {
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            var remoteIps = new List<string>();
            using (var list = _conn.CreateCommand())
            {
                list.Transaction = tx;
                list.CommandText = "SELECT remote_ip FROM firewall_blocks ORDER BY remote_ip;";
                using var reader = list.ExecuteReader();
                while (reader.Read())
                    remoteIps.Add(reader.GetString(0));
            }

            using var delete = _conn.CreateCommand();
            delete.Transaction = tx;
            delete.CommandText = "DELETE FROM firewall_blocks;";
            delete.ExecuteNonQuery();
            if (remoteIps.Count > 0)
            {
                AppendAuditInternal(tx, actor, "FIREWALL_BLOCKS_CLEARED", "firewall", new
                {
                    remoteIps,
                    windowsSid,
                    processId
                });
            }
            tx.Commit();
        }
    }

    private static DateTimeOffset ParseStoredTimestamp(string value, string fieldName)
    {
        if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp))
            throw new InvalidDataException($"The stored {fieldName} is invalid.");
        return timestamp.ToUniversalTime();
    }

    private static double ReadThreshold(
        IReadOnlyDictionary<string, string> values,
        string key,
        double defaultValue)
    {
        if (!values.TryGetValue(key, out string? value)) return defaultValue;
        if (!double.TryParse(value, System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out double threshold) ||
            !double.IsFinite(threshold))
        {
            throw new InvalidDataException($"The stored {key} setting is invalid.");
        }

        return threshold;
    }

    private void UpsertMeta(SqliteTransaction tx, string key, string value)
    {
        using var cmd = _conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO ledger_meta (key, value) VALUES ($key, $value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$value", value);
        cmd.ExecuteNonQuery();
    }

    public void CreateUserAccount(
        string actor,
        string username,
        string password,
        UserPermissions permissions,
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        EnsureAdmin(actor);
        ValidateUserAccount(username, password, permissions);

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 120_000, HashAlgorithmName.SHA256, 32);
        string encoded = $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";

        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO admin_accounts (username, password_hash, created_at, role, permissions) VALUES ($u, $h, $ts, $role, $permissions);";
            cmd.Parameters.AddWithValue("$u", username.Trim());
            cmd.Parameters.AddWithValue("$h", encoded);
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$role", UserRole.User.ToString());
            cmd.Parameters.AddWithValue("$permissions", (int)permissions);
            cmd.ExecuteNonQuery();
            AppendAuditInternal(tx, actor, "USER_ACCOUNT_CREATED", username.Trim(), new
            {
                permissions = permissions.ToString(),
                windowsSid = actorWindowsSid,
                processId = actorProcessId
            });
            tx.Commit();
        }
    }

    public void UpdateUserPermissions(
        string actor,
        string username,
        UserPermissions permissions,
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        EnsureAdmin(actor);
        if ((permissions & ~AssignablePermissions) != 0)
            throw new ArgumentOutOfRangeException(nameof(permissions), "The selected permissions are not assignable.");

        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE admin_accounts SET permissions = $permissions WHERE username = $u AND role = $role;";
            cmd.Parameters.AddWithValue("$permissions", (int)permissions);
            cmd.Parameters.AddWithValue("$u", username.Trim());
            cmd.Parameters.AddWithValue("$role", UserRole.User.ToString());
            if (cmd.ExecuteNonQuery() != 1)
                throw new InvalidOperationException("The selected user account does not exist or is not a user account.");

            AppendAuditInternal(tx, actor, "USER_PERMISSIONS_UPDATED", username.Trim(), new
            {
                permissions = permissions.ToString(),
                windowsSid = actorWindowsSid,
                processId = actorProcessId
            });
            tx.Commit();
        }
    }

    public bool HasPermission(string username, UserPermissions permission)
    {
        return GetAccount(username)?.HasPermission(permission) == true;
    }

    public long RecordEventAndAudit(
        string remoteIp,
        string processName,
        int remotePort,
        double[] signalWeights,
        double riskScore,
        DecisionAction action,
        string reason,
        string actor = "sensor")
    {
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            string ts = DateTimeOffset.UtcNow.ToString("O");
            string weightsJson = JsonSerializer.Serialize(signalWeights);

            using var evCmd = _conn.CreateCommand();
            evCmd.Transaction = tx;
            evCmd.CommandText = """
                INSERT INTO security_events (ts_utc, remote_ip, process_name, remote_port, signal_weights_json, risk_score, action, reason)
                VALUES ($ts, $ip, $proc, $port, $w, $score, $act, $reason);
                SELECT last_insert_rowid();
                """;
            evCmd.Parameters.AddWithValue("$ts", ts);
            evCmd.Parameters.AddWithValue("$ip", remoteIp);
            evCmd.Parameters.AddWithValue("$proc", processName);
            evCmd.Parameters.AddWithValue("$port", remotePort);
            evCmd.Parameters.AddWithValue("$w", weightsJson);
            evCmd.Parameters.AddWithValue("$score", riskScore);
            evCmd.Parameters.AddWithValue("$act", action.ToString());
            evCmd.Parameters.AddWithValue("$reason", reason);
            long eventId = (long)(evCmd.ExecuteScalar() ?? 0L);

            AppendAuditInternal(tx, actor, $"DECISION_{action}", remoteIp, new { eventId, riskScore, reason });
            tx.Commit();
            return eventId;
        }
    }

    public void AppendAudit(string actor, string action, string target, object details)
    {
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            AppendAuditInternal(tx, actor, action, target, details);
            tx.Commit();
        }
    }

    public void LabelEvent(
        long eventId,
        EventLabel label,
        string actor,
        string? actorWindowsSid = null,
        int? actorProcessId = null)
    {
        EnsurePermission(actor, UserPermissions.ManageEvents);
        lock (_writeLock)
        {
            using var tx = BeginImmediate();
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE security_events SET label = $lbl WHERE id = $id;";
            cmd.Parameters.AddWithValue("$lbl", (int)label);
            cmd.Parameters.AddWithValue("$id", eventId);
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tx, actor, $"LABEL_{label}", $"event:{eventId}", new
            {
                eventId,
                label = label.ToString(),
                windowsSid = actorWindowsSid,
                processId = actorProcessId
            });
            tx.Commit();
        }
    }

    private const UserPermissions AssignablePermissions =
        UserPermissions.ViewDashboard |
        UserPermissions.ManageEvents |
        UserPermissions.ManageFirewall |
        UserPermissions.ManagePolicy;

    private static void ValidateUserAccount(string username, string password, UserPermissions permissions)
    {
        if (string.IsNullOrWhiteSpace(username) || username.Length > 128)
            throw new ArgumentException("Username is required and must be no longer than 128 characters.", nameof(username));
        if (string.IsNullOrEmpty(password) || password.Length < 8)
            throw new ArgumentException("Password must be at least 8 characters.", nameof(password));
        if ((permissions & ~AssignablePermissions) != 0)
            throw new ArgumentOutOfRangeException(nameof(permissions), "The selected permissions are not assignable.");
    }

    private void EnsureAdmin(string actor)
    {
        lock (_writeLock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT role FROM admin_accounts WHERE username = $u;";
            cmd.Parameters.AddWithValue("$u", actor.Trim());
            if (!string.Equals(cmd.ExecuteScalar() as string, UserRole.Admin.ToString(), StringComparison.Ordinal))
                throw new UnauthorizedAccessException("Only an administrator can manage user accounts.");
        }
    }

    private void EnsurePermission(string actor, UserPermissions permission)
    {
        if (!HasPermission(actor, permission))
            throw new UnauthorizedAccessException($"The account does not have the {permission} permission.");
    }

    public IReadOnlyList<HistoricalEventRecord> GetHistoricalEvents(int limit = 500)
    {
        lock (_writeLock)
        {
            var list = new List<HistoricalEventRecord>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = $"SELECT id, remote_ip, signal_weights_json, action, label, ts_utc, process_name, remote_port, risk_score, reason FROM security_events ORDER BY id DESC LIMIT {Math.Clamp(limit, 1, 5000)};";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                long id = r.GetInt64(0);
                string ip = r.GetString(1);
                double[] weights = JsonSerializer.Deserialize<double[]>(r.GetString(2)) ?? Array.Empty<double>();
                if (!Enum.TryParse<DecisionAction>(r.GetString(3), out var act))
                    throw new InvalidDataException("The stored security event action is invalid.");
                var lbl = (EventLabel)r.GetInt32(4);
                if (!DateTimeOffset.TryParse(r.GetString(5), out var timestamp))
                    throw new InvalidDataException("The stored security event timestamp is invalid.");
                list.Add(new HistoricalEventRecord(
                    id, ip, weights, act, lbl, timestamp, r.GetString(6), r.GetInt32(7), r.GetDouble(8), r.GetString(9)));
            }
            return list;
        }
    }

    public bool VerifyChain()
    {
        lock (_writeLock)
        {
            string expectedPrev = new string('0', 64);
            string? lastMac = null;

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT ts_utc, actor, action, target, details_json, prev_mac, mac FROM audit_chain ORDER BY id ASC;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                string prevMac = r.GetString(5);
                string mac = r.GetString(6);
                if (!string.Equals(prevMac, expectedPrev, StringComparison.Ordinal))
                    return false;

                string recomputed = ComputeHmac(prevMac, r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4));
                if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(mac), Encoding.ASCII.GetBytes(recomputed)))
                    return false;

                expectedPrev = mac;
                lastMac = mac;
            }

            if (lastMac is not null)
            {
                using var headCmd = _conn.CreateCommand();
                headCmd.CommandText = "SELECT value FROM ledger_meta WHERE key = 'head_mac';";
                string? headAnchor = headCmd.ExecuteScalar() as string;
                if (!string.Equals(headAnchor, lastMac, StringComparison.Ordinal))
                    return false;
            }

            return true;
        }
    }

    private void AppendAuditInternal(SqliteTransaction tx, string actor, string action, string target, object details)
    {
        using var lastCmd = _conn.CreateCommand();
        lastCmd.Transaction = tx;
        lastCmd.CommandText = "SELECT mac FROM audit_chain ORDER BY id DESC LIMIT 1;";
        string prevMac = (lastCmd.ExecuteScalar() as string) ?? new string('0', 64);

        string ts = DateTimeOffset.UtcNow.ToString("O");
        string detailsJson = JsonSerializer.Serialize(details);
        string mac = ComputeHmac(prevMac, ts, actor, action, target, detailsJson);

        using var ins = _conn.CreateCommand();
        ins.Transaction = tx;
        ins.CommandText = """
            INSERT INTO audit_chain (ts_utc, actor, action, target, details_json, prev_mac, mac)
            VALUES ($ts, $actor, $action, $target, $details, $prev, $mac);
            """;
        ins.Parameters.AddWithValue("$ts", ts);
        ins.Parameters.AddWithValue("$actor", actor);
        ins.Parameters.AddWithValue("$action", action);
        ins.Parameters.AddWithValue("$target", target);
        ins.Parameters.AddWithValue("$details", detailsJson);
        ins.Parameters.AddWithValue("$prev", prevMac);
        ins.Parameters.AddWithValue("$mac", mac);
        ins.ExecuteNonQuery();

        using var meta = _conn.CreateCommand();
        meta.Transaction = tx;
        meta.CommandText = """
            INSERT INTO ledger_meta (key, value) VALUES ('head_mac', $mac)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        meta.Parameters.AddWithValue("$mac", mac);
        meta.ExecuteNonQuery();
    }

    private string ComputeHmac(string prevMac, string ts, string actor, string action, string target, string detailsJson)
    {
        string payload = $"{prevMac}|{ts}|{actor}|{action}|{target}|{detailsJson}";
        using var hmac = new HMACSHA256(_hmacKey);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
    }

    private SqliteTransaction BeginImmediate() =>
        _conn.BeginTransaction(System.Data.IsolationLevel.Serializable);

    public void CheckpointWal()
    {
        lock (_writeLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            CheckpointWalCore();
        }
    }

    private void CheckpointWalCore()
    {
        using var command = _conn.CreateCommand();
        command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            throw new IOException("SQLite did not return a WAL checkpoint result.");

        if (reader.GetInt32(0) != 0)
            throw new IOException("SQLite could not complete the WAL checkpoint because the database is busy.");
    }

    public void Dispose()
    {
        lock (_writeLock)
        {
            if (_disposed)
                return;

            try
            {
                CheckpointWalCore();
            }
            finally
            {
                _conn.Close();
                SqliteConnection.ClearPool(_conn);
                _conn.Dispose();
                CryptographicOperations.ZeroMemory(_hmacKey);
                _disposed = true;
            }
        }
    }
}
