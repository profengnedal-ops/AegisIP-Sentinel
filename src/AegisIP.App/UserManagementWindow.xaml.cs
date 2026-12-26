using System.Windows;
using System.Windows.Controls;
using AegisIP.Core.Models;
using AegisIP.Ipc;

namespace AegisIP.App;

public partial class UserManagementWindow : Window
{
    private readonly SentinelPipeClient _client;

    public UserManagementWindow(SentinelPipeClient client)
    {
        InitializeComponent();
        _client = client;
        RefreshUsers();
    }

    private IReadOnlyList<UserAccount> RefreshUsers()
    {
        var accounts = _client
            .Send<EmptyPayload, UserList>(IpcOperation.GetUsers, new EmptyPayload())
            .Accounts;
        GridUsers.ItemsSource = accounts;
        return accounts;
    }

    private UserPermissions SelectedPermissions()
    {
        UserPermissions permissions = UserPermissions.None;
        if (ChkViewDashboard.IsChecked == true) permissions |= UserPermissions.ViewDashboard;
        if (ChkManageEvents.IsChecked == true) permissions |= UserPermissions.ManageEvents;
        if (ChkManageFirewall.IsChecked == true) permissions |= UserPermissions.ManageFirewall;
        if (ChkManagePolicy.IsChecked == true) permissions |= UserPermissions.ManagePolicy;
        return permissions;
    }

    private void SetPermissions(UserPermissions permissions)
    {
        ChkViewDashboard.IsChecked = (permissions & UserPermissions.ViewDashboard) != 0;
        ChkManageEvents.IsChecked = (permissions & UserPermissions.ManageEvents) != 0;
        ChkManageFirewall.IsChecked = (permissions & UserPermissions.ManageFirewall) != 0;
        ChkManagePolicy.IsChecked = (permissions & UserPermissions.ManagePolicy) != 0;
    }

    private void GridUsers_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (GridUsers.SelectedItem is UserAccount account && account.Role == UserRole.User)
            SetPermissions(account.Permissions);
        else
            SetPermissions(UserPermissions.None);
    }

    private void BtnCreateUser_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _client.Send(
                IpcOperation.CreateUser,
                new CreateUserPayload(TxtUsername.Text, TxtPassword.Password, SelectedPermissions()));
            TxtStatus.Text = "تم إنشاء حساب المستخدم.";
            TxtStatus.Foreground = System.Windows.Media.Brushes.LightGreen;
            TxtUsername.Clear();
            TxtPassword.Clear();
            RefreshUsers();
        }
        catch (Exception ex)
        {
            TxtStatus.Text = ex.Message;
            TxtStatus.Foreground = System.Windows.Media.Brushes.IndianRed;
        }
    }

    private void BtnSavePermissions_Click(object sender, RoutedEventArgs e)
    {
        if (GridUsers.SelectedItem is not UserAccount account || account.Role != UserRole.User)
        {
            TxtStatus.Text = "اختر حساب مستخدم أولاً.";
            TxtStatus.Foreground = System.Windows.Media.Brushes.IndianRed;
            return;
        }

        try
        {
            _client.Send(
                IpcOperation.UpdateUserPermissions,
                new UpdatePermissionsPayload(account.Username, SelectedPermissions()));
            TxtStatus.Text = "تم حفظ الصلاحيات وتسجيل العملية في سجل التدقيق.";
            TxtStatus.Foreground = System.Windows.Media.Brushes.LightGreen;
            var accounts = RefreshUsers();
            GridUsers.SelectedItem = accounts.Single(a => a.Username == account.Username);
        }
        catch (Exception ex)
        {
            TxtStatus.Text = ex.Message;
            TxtStatus.Foreground = System.Windows.Media.Brushes.IndianRed;
        }
    }
}
