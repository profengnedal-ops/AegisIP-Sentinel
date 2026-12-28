using System.IO;
using System.Text.Json;

namespace AegisIP.App.Services;

public sealed record UserPreferences(string LanguageCode, string GlobalThreatMapUrl)
{
    public static UserPreferences Default { get; } =
        new("AR", "https://cybermap.kaspersky.com/");
}

public sealed class UserPreferencesStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string _path = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "AegisIP",
        "user-preferences.json");

    public UserPreferences Load()
    {
        if (!File.Exists(_path))
            return UserPreferences.Default;

        UserPreferences preferences = JsonSerializer.Deserialize<UserPreferences>(
            File.ReadAllText(_path),
            JsonOptions) ?? throw new InvalidDataException("The AegisIP user preferences file is empty.");

        if (preferences.LanguageCode is not ("AR" or "EN"))
            throw new InvalidDataException("The AegisIP user preferences contain an unsupported language code.");

        return preferences;
    }

    public void Save(UserPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        if (preferences.LanguageCode is not ("AR" or "EN"))
            throw new ArgumentException("Language code must be AR or EN.", nameof(preferences));

        string directory = Path.GetDirectoryName(_path)
            ?? throw new InvalidOperationException("The user preferences path has no parent directory.");
        Directory.CreateDirectory(directory);
        string temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporaryPath, JsonSerializer.Serialize(preferences, JsonOptions));
            File.Move(temporaryPath, _path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }
}
