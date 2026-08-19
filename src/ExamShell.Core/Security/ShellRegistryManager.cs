using System.Runtime.Versioning;
using Microsoft.Win32;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public static class ShellRegistryManager
{
    private const string WinlogonKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string ShellValueName = "Shell";
    private const string BackupValueName = "ExamShell_Backup_OriginalShell";

    /// <summary>
    /// Reads the current system-wide or user-level Winlogon shell setting.
    /// </summary>
    public static string GetCurrentShell()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(WinlogonKeyPath, false);
            return key?.GetValue(ShellValueName)?.ToString() ?? "explorer.exe";
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Watchdog, $"Failed to read Winlogon Shell: {ex.Message}");
            return "explorer.exe";
        }
    }

    /// <summary>
    /// Backs up the original shell and replaces it with the ExamShell application executable.
    /// </summary>
    public static bool SetCustomShell(string appExecutablePath)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(WinlogonKeyPath, true);
            if (key == null)
            {
                ShellLogger.Error(LogCategory.Watchdog, "Unable to open Winlogon registry key with write access.");
                return false;
            }

            var currentShell = key.GetValue(ShellValueName)?.ToString() ?? "explorer.exe";
            if (!currentShell.Equals(appExecutablePath, StringComparison.OrdinalIgnoreCase))
            {
                // Backup existing shell if backup doesn't exist
                if (key.GetValue(BackupValueName) == null)
                {
                    key.SetValue(BackupValueName, currentShell, RegistryValueKind.String);
                    ShellLogger.Info(LogCategory.Watchdog, $"Backed up original shell: {currentShell}");
                }

                key.SetValue(ShellValueName, appExecutablePath, RegistryValueKind.String);
                ShellLogger.Info(LogCategory.Watchdog, $"Set custom Winlogon Shell to: {appExecutablePath}");
            }

            return true;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Watchdog, $"Failed to set custom shell: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Restores the original Winlogon shell (e.g. explorer.exe) from backup.
    /// </summary>
    public static bool RestoreOriginalShell()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(WinlogonKeyPath, true);
            if (key == null)
            {
                return false;
            }

            var backup = key.GetValue(BackupValueName)?.ToString();
            var targetShell = string.IsNullOrWhiteSpace(backup) ? "explorer.exe" : backup;

            key.SetValue(ShellValueName, targetShell, RegistryValueKind.String);
            key.DeleteValue(BackupValueName, false);

            ShellLogger.Info(LogCategory.Watchdog, $"Restored Winlogon Shell to: {targetShell}");
            return true;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Watchdog, $"Failed to restore original shell: {ex.Message}");
            return false;
        }
    }
}
