using System.Security.AccessControl;
using System.Security.Principal;

namespace AegisIP.Service.Security;

// [Draft / Needs Local Verification] ACL enforcement must be checked on installed Windows 10/11 VMs.
public static class ServiceDataDirectory
{
    public static void Secure(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(fullPath);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administratorsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        SecureDirectory(new DirectoryInfo(fullPath), systemSid, administratorsSid);
        Verify(fullPath);
    }

    public static void Verify(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string fullPath = Path.GetFullPath(path);
        if (!Directory.Exists(fullPath))
            throw new DirectoryNotFoundException($"The service data directory was not found at '{fullPath}'.");

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administratorsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        VerifyDirectory(new DirectoryInfo(fullPath), systemSid, administratorsSid);
    }

    private static void SecureDirectory(
        DirectoryInfo directory,
        SecurityIdentifier systemSid,
        SecurityIdentifier administratorsSid)
    {
        RejectReparsePoint(directory.FullName);

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(systemSid);
        AddFullControl(
            security,
            systemSid,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        AddFullControl(
            security,
            administratorsSid,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        directory.SetAccessControl(security);
        VerifyAccessRules(directory.GetAccessControl(), directory.FullName, true, systemSid, administratorsSid);

        foreach (string entry in Directory.EnumerateFileSystemEntries(directory.FullName))
        {
            RejectReparsePoint(entry);
            if ((File.GetAttributes(entry) & FileAttributes.Directory) != 0)
            {
                SecureDirectory(new DirectoryInfo(entry), systemSid, administratorsSid);
            }
            else
            {
                SecureFile(new FileInfo(entry), systemSid, administratorsSid);
            }
        }
    }

    private static void SecureFile(
        FileInfo file,
        SecurityIdentifier systemSid,
        SecurityIdentifier administratorsSid)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(systemSid);
        AddFullControl(security, systemSid, InheritanceFlags.None);
        AddFullControl(security, administratorsSid, InheritanceFlags.None);
        file.SetAccessControl(security);
        VerifyAccessRules(file.GetAccessControl(), file.FullName, false, systemSid, administratorsSid);
    }

    private static void VerifyDirectory(
        DirectoryInfo directory,
        SecurityIdentifier systemSid,
        SecurityIdentifier administratorsSid)
    {
        RejectReparsePoint(directory.FullName);
        VerifyAccessRules(directory.GetAccessControl(), directory.FullName, true, systemSid, administratorsSid);

        foreach (string entry in Directory.EnumerateFileSystemEntries(directory.FullName))
        {
            RejectReparsePoint(entry);
            if ((File.GetAttributes(entry) & FileAttributes.Directory) != 0)
            {
                VerifyDirectory(new DirectoryInfo(entry), systemSid, administratorsSid);
            }
            else
            {
                var file = new FileInfo(entry);
                VerifyAccessRules(file.GetAccessControl(), file.FullName, false, systemSid, administratorsSid);
            }
        }
    }

    private static void VerifyAccessRules(
        FileSystemSecurity security,
        string path,
        bool isDirectory,
        SecurityIdentifier systemSid,
        SecurityIdentifier administratorsSid)
    {
        if (!security.AreAccessRulesProtected ||
            security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !owner.Equals(systemSid))
        {
            throw new UnauthorizedAccessException(
                $"The service data path '{path}' is not protected or is not owned by LocalSystem.");
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        if (rules.Count != 2)
            throw new UnauthorizedAccessException($"The service data path '{path}' has unexpected access rules.");

        var permittedSids = new HashSet<string>(StringComparer.Ordinal)
        {
            systemSid.Value,
            administratorsSid.Value
        };
        var observedSids = new HashSet<string>(StringComparer.Ordinal);
        InheritanceFlags expectedInheritance = isDirectory
            ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
            : InheritanceFlags.None;

        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule accessRule ||
                accessRule.IdentityReference is not SecurityIdentifier sid ||
                !permittedSids.Contains(sid.Value) ||
                !observedSids.Add(sid.Value) ||
                accessRule.AccessControlType != AccessControlType.Allow ||
                accessRule.IsInherited ||
                accessRule.FileSystemRights != FileSystemRights.FullControl ||
                accessRule.InheritanceFlags != expectedInheritance ||
                accessRule.PropagationFlags != PropagationFlags.None)
            {
                throw new UnauthorizedAccessException(
                    $"The service data path '{path}' grants unexpected filesystem access.");
            }
        }

        if (!observedSids.SetEquals(permittedSids))
            throw new UnauthorizedAccessException($"The service data path '{path}' is missing a required access rule.");
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException($"The service data path '{path}' cannot be a reparse point.");
    }

    private static void AddFullControl(
        FileSystemSecurity security,
        SecurityIdentifier sid,
        InheritanceFlags inheritance)
    {
        security.AddAccessRule(new FileSystemAccessRule(
            sid,
            FileSystemRights.FullControl,
            inheritance,
            PropagationFlags.None,
            AccessControlType.Allow));
    }
}
