using System.Security.AccessControl;
using System.Security.Principal;

namespace AegisIP.Service.Security;

public static class ServiceDataDirectory
{
    public static void Secure(string path)
    {
        Directory.CreateDirectory(path);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var directoryInfo = new DirectoryInfo(path);
        if ((directoryInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The service data directory cannot be a reparse point.");

        var directorySecurity = new DirectorySecurity();
        directorySecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        directorySecurity.SetOwner(systemSid);
        AddFullControl(directorySecurity, WellKnownSidType.LocalSystemSid,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        AddFullControl(directorySecurity, WellKnownSidType.BuiltinAdministratorsSid,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        directoryInfo.SetAccessControl(directorySecurity);

        foreach (string filePath in Directory.EnumerateFiles(path))
        {
            if ((File.GetAttributes(filePath) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Service data files cannot be reparse points.");

            var fileSecurity = new FileSecurity();
            fileSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fileSecurity.SetOwner(systemSid);
            AddFullControl(fileSecurity, WellKnownSidType.LocalSystemSid, InheritanceFlags.None);
            AddFullControl(fileSecurity, WellKnownSidType.BuiltinAdministratorsSid, InheritanceFlags.None);
            new FileInfo(filePath).SetAccessControl(fileSecurity);
        }
    }

    private static void AddFullControl(
        FileSystemSecurity security,
        WellKnownSidType sidType,
        InheritanceFlags inheritance)
    {
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(sidType, null),
            FileSystemRights.FullControl,
            inheritance,
            PropagationFlags.None,
            AccessControlType.Allow));
    }
}
