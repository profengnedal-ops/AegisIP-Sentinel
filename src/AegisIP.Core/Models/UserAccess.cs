namespace AegisIP.Core.Models;

[Flags]
public enum UserPermissions
{
    None = 0,
    ViewDashboard = 1,
    ManageEvents = 2,
    ManageFirewall = 4,
    ManagePolicy = 8
}

public enum UserRole
{
    Admin,
    User
}

public sealed record UserAccount(string Username, UserRole Role, UserPermissions Permissions)
{
    public bool HasPermission(UserPermissions permission) =>
        Role == UserRole.Admin || (Permissions & permission) == permission;
}
