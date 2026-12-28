using System.Windows.Controls;
using System.Windows;
using System.ComponentModel;

namespace AegisIP.App.Views;

public partial class LoginView : UserControl
{
    public LoginView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.OldValue is INotifyPropertyChanged previous)
            previous.PropertyChanged -= OnViewModelPropertyChanged;
        if (e.NewValue is INotifyPropertyChanged current)
            current.PropertyChanged += OnViewModelPropertyChanged;
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ViewModels.LoginViewModel.Password) &&
            sender is ViewModels.LoginViewModel viewModel &&
            string.IsNullOrEmpty(viewModel.Password))
        {
            PasswordField.Clear();
        }
    }

    private void PasswordField_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is ViewModels.LoginViewModel viewModel)
            viewModel.Password = PasswordField.Password;
    }
}
