using System.IO;
using System.Windows;
using System.Text.Json;
using AegisIP.Core.Platform;

namespace AegisIP.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (!OperatingSystem.IsWindows() ||
            !WindowsBuildSupport.IsSupported(Environment.OSVersion.Version))
        {
            MessageBox.Show(
                WindowsBuildSupport.UnsupportedMessage,
                "AegisIP Sentinel",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown();
            return;
        }

        try
        {
            new MainWindow().Show();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            MessageBox.Show(
                $"AegisIP user preferences could not be loaded: {ex.Message}",
                "AegisIP Sentinel",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown();
        }
    }
}
