using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public static class EnvironmentGuard
{
    private const int SM_REMOTESESSION = 0x1000;
    private const int SM_REMOTECONTROL = 0x2001;
    private const int SM_CMONITORS = 80;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    private static readonly string[] KnownRemoteProcessSignatures =
    {
        "teamviewer",
        "anydesk",
        "remotedesktop",
        "rdpclip",
        "mstsc",
        "rustdesk",
        "ultraviewer",
        "parsec",
        "vncserver",
        "winvnc",
        "tv_w32",
        "logmein",
        "splashtop",
        "ammyy",
        "dwservice",
        "chrome_remote_desktop"
    };

    public record EnvironmentStatus(
        bool IsMultiMonitor,
        int MonitorCount,
        bool IsRemoteSession,
        List<string> DetectedRemoteTools
    );

    /// <summary>
    /// Evaluates multi-monitor setup and remote desktop / screen sharing processes.
    /// </summary>
    public static EnvironmentStatus CheckEnvironment()
    {
        var monitorCount = GetSystemMetrics(SM_CMONITORS);
        if (monitorCount <= 0)
        {
            monitorCount = 1;
        }

        var isMultiMonitor = monitorCount > 1;
        var isRemote = GetSystemMetrics(SM_REMOTESESSION) != 0 || GetSystemMetrics(SM_REMOTECONTROL) != 0;

        var detectedTools = new List<string>();
        try
        {
            var running = Process.GetProcesses();
            foreach (var proc in running)
            {
                var name = proc.ProcessName.ToLowerInvariant();
                foreach (var signature in KnownRemoteProcessSignatures)
                {
                    if (name.Contains(signature))
                    {
                        detectedTools.Add(proc.ProcessName);
                        break;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Lifecycle, $"Error scanning running processes for remote tools: {ex.Message}");
        }

        return new EnvironmentStatus(
            isMultiMonitor,
            monitorCount,
            isRemote,
            detectedTools
        );
    }

    /// <summary>
    /// Configures USB mass storage driver startup behavior.
    /// Start=4 disables USB storage; Start=3 enables it.
    /// </summary>
    public static bool SetUsbStorageBlocked(bool block)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR", true);
            if (key != null)
            {
                var value = block ? 4 : 3;
                key.SetValue("Start", value, RegistryValueKind.DWord);
                ShellLogger.Info(LogCategory.Lifecycle, $"USB storage setting updated to Start={value} (Blocked={block})");
                return true;
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Lifecycle, $"Failed to toggle USB storage registry key (requires elevation): {ex.Message}");
        }

        return false;
    }
}
