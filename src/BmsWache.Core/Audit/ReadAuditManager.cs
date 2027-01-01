using System.Security.AccessControl;
using System.Security.Principal;

namespace BmsWache.Core.Audit;

public enum AuditScope
{
    File,

    DirectoryTree,
}

// Windows needs file system auditing enabled to log event 4663.
public static class ReadAuditManager
{
    // The name of the Everyone group depends on the system language.
    private static readonly SecurityIdentifier Everyone = new(WellKnownSidType.WorldSid, null);

    public static bool Enable(string path, AuditScope scope) => Apply(path, scope, remove: false);

    public static bool Disable(string path, AuditScope scope) => Apply(path, scope, remove: true);

    private static bool Apply(string path, AuditScope scope, bool remove)
    {
        try
        {
            if (scope == AuditScope.DirectoryTree)
            {
                ApplyToDirectory(path, remove);
            }
            else
            {
                ApplyToFile(path, remove);
            }

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static void ApplyToFile(string path, bool remove)
    {
        var info = new FileInfo(path);
        FileSecurity security = info.GetAccessControl(AccessControlSections.Audit);

        var rule = new FileSystemAuditRule(
            Everyone,
            FileSystemRights.ReadData,
            InheritanceFlags.None,
            PropagationFlags.None,
            AuditFlags.Success);

        if (remove)
        {
            security.RemoveAuditRuleAll(rule);
        }
        else
        {
            security.AddAuditRule(rule);
        }

        info.SetAccessControl(security);
    }

    private static void ApplyToDirectory(string path, bool remove)
    {
        var info = new DirectoryInfo(path);
        DirectorySecurity security = info.GetAccessControl(AccessControlSections.Audit);

        // New files and subfolders inherit the audit rule.
        var rule = new FileSystemAuditRule(
            Everyone,
            FileSystemRights.ReadData,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AuditFlags.Success);

        if (remove)
        {
            security.RemoveAuditRuleAll(rule);
        }
        else
        {
            security.AddAuditRule(rule);
        }

        info.SetAccessControl(security);
    }
}
