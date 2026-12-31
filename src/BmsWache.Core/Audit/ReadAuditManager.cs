using System.Security.AccessControl;
using System.Security.Principal;

namespace BmsWache.Core.Audit;

public enum AuditScope
{
    /// <summary>A single file.</summary>
    File,

    /// <summary>A directory and everything created under it, now and later.</summary>
    DirectoryTree,
}

/// <summary>
/// Attaches and removes the "audit read access" entry (SACL) that makes Windows
/// write event 4663 when something opens a protected object for reading.
/// Requires SeSecurityPrivilege, i.e. an elevated process.
/// </summary>
public static class ReadAuditManager
{
    // S-1-1-0 "Everyone" by SID, because the group name is localised.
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

        // Inherit onto contained files and subdirectories so new profiles and
        // freshly created credential files are covered without re-running.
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
