using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;

namespace AegisIP.App;

public static class LegacyStoreArchiver
{
    public static string? ArchiveCurrentProfile()
    {
        string localDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AegisIP");
        string legacyDatabase = Path.Combine(localDirectory, "aegisip.sqlite");
        if (!File.Exists(legacyDatabase)) return null;

        string archiveDirectory = Path.Combine(localDirectory, "archive");
        string archiveDatabase = Path.Combine(archiveDirectory, "legacy.sqlite");
        string legacyKey = legacyDatabase + ".dpapi.key";
        string archiveKey = archiveDatabase + ".dpapi.key";
        Directory.CreateDirectory(archiveDirectory);

        if (File.Exists(archiveDatabase))
        {
            ValidateArchive(archiveDatabase);
            CopyLegacyKeyIfNeeded(legacyKey, archiveKey);
            return archiveDatabase;
        }

        string temporaryDatabase = archiveDatabase + $".{Guid.NewGuid():N}.tmp";
        try
        {
            using (var source = new SqliteConnection(
                       new SqliteConnectionStringBuilder
                       {
                           DataSource = legacyDatabase,
                           Mode = SqliteOpenMode.ReadOnly
                       }.ToString()))
            using (var destination = new SqliteConnection(
                       new SqliteConnectionStringBuilder
                       {
                           DataSource = temporaryDatabase,
                           Mode = SqliteOpenMode.ReadWriteCreate
                       }.ToString()))
            {
                source.Open();
                destination.Open();
                source.BackupDatabase(destination);
            }

            ValidateArchive(temporaryDatabase);
            try
            {
                File.Move(temporaryDatabase, archiveDatabase);
            }
            catch (IOException) when (File.Exists(archiveDatabase))
            {
                ValidateArchive(archiveDatabase);
            }

            CopyLegacyKeyIfNeeded(legacyKey, archiveKey);
            return archiveDatabase;
        }
        finally
        {
            foreach (string suffix in new[] { "", "-wal", "-shm" })
            {
                string temporaryFile = temporaryDatabase + suffix;
                if (File.Exists(temporaryFile))
                    File.Delete(temporaryFile);
            }
        }
    }

    private static void ValidateArchive(string databasePath)
    {
        using var connection = new SqliteConnection(
            new SqliteConnectionStringBuilder
            {
                DataSource = databasePath,
                Mode = SqliteOpenMode.ReadOnly
            }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA quick_check;";
        if (!string.Equals(command.ExecuteScalar()?.ToString(), "ok", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The archived legacy database failed SQLite integrity validation.");
    }

    private static void CopyLegacyKeyIfNeeded(string sourceKey, string archiveKey)
    {
        if (!File.Exists(sourceKey))
            return;
        if (File.Exists(archiveKey))
        {
            EnsureKeysMatch(sourceKey, archiveKey);
            return;
        }

        string temporaryKey = archiveKey + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.Copy(sourceKey, temporaryKey);
            try
            {
                File.Move(temporaryKey, archiveKey);
            }
            catch (IOException) when (File.Exists(archiveKey))
            {
                EnsureKeysMatch(sourceKey, archiveKey);
            }
        }
        finally
        {
            if (File.Exists(temporaryKey))
                File.Delete(temporaryKey);
        }
    }

    private static void EnsureKeysMatch(string sourceKey, string archiveKey)
    {
        if (!File.ReadAllBytes(sourceKey).SequenceEqual(File.ReadAllBytes(archiveKey)))
            throw new IOException("The archived legacy DPAPI key does not match the source key.");
    }
}
