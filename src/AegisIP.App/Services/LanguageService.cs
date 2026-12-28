using AegisIP.App.ViewModels;
using AegisIP.Core.Localization;

namespace AegisIP.App.Services;

public sealed class LanguageService : ObservableObject
{
    private UiLanguage _currentLanguage;

    public LanguageService(UiLanguage currentLanguage) =>
        _currentLanguage = currentLanguage;

    public UiLanguage CurrentLanguage => _currentLanguage;
    public string Code => _currentLanguage == UiLanguage.Arabic ? "AR" : "EN";
    public string ToggleTargetLabel => _currentLanguage == UiLanguage.Arabic ? "EN" : "AR";
    public string this[string key] => LanguageCatalog.Translate(key, _currentLanguage);

    public event EventHandler? LanguageChanged;

    public void Toggle()
    {
        _currentLanguage = _currentLanguage == UiLanguage.Arabic
            ? UiLanguage.English
            : UiLanguage.Arabic;
        RaisePropertyChanged(nameof(CurrentLanguage));
        RaisePropertyChanged(nameof(Code));
        RaisePropertyChanged(nameof(ToggleTargetLabel));
        RaisePropertyChanged("Item[]");
        LanguageChanged?.Invoke(this, EventArgs.Empty);
    }

    public string Translate(string key) => LanguageCatalog.Translate(key, _currentLanguage);

    public string Format(string key, params object[] arguments) =>
        LanguageCatalog.Format(key, _currentLanguage, arguments);
}
