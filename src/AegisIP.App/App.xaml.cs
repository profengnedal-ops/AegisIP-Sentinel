using System.Windows;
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

        new MainWindow().Show();
    }
}
