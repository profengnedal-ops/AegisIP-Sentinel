using System.Windows.Controls;
using System.Windows;

namespace AegisIP.App.Views;

public partial class LoginView : UserControl
{
    public LoginView()
    {
        InitializeComponent();
    }

    private void PasswordField_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is ViewModels.LoginViewModel viewModel)
            viewModel.Password = PasswordField.Password;
    }
}
