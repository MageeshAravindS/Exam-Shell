using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using ExamShell.Core.Logging;
using VMDetector.Core;
using VMDetector.Core.Models;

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
        List<string> DetectedRemoteTools,
        bool IsVirtualMachine,
        double VmConfidencePercentage,
        string? VmDetails,
        List<string> DetectedBlockedCaptureTools
    );

    /// <summary>
    /// Evaluates multi-monitor setup, remote desktop / screen sharing processes, hypervisor/VM execution,
    /// and running screen-capture tools.
    /// </summary>
    public static async Task<EnvironmentStatus> CheckEnvironmentAsync(
        bool checkVm = true,
        IEnumerable<string>? blockedCaptureTools = null,
        CancellationToken token = default)
    {
        var monitorCount = GetSystemMetrics(SM_CMONITORS);
        if (monitorCount <= 0)
        {
            monitorCount = 1;
        }

        var isMultiMonitor = monitorCount > 1;
        var isRemote = GetSystemMetrics(SM_REMOTESESSION) != 0 || GetSystemMetrics(SM_REMOTECONTROL) != 0;

        var detectedTools = new List<string>();
        var detectedCaptureTools = new List<string>();

        var blockedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (blockedCaptureTools != null)
        {
            foreach (var item in blockedCaptureTools)
            {
                var clean = Path.GetFileNameWithoutExtension(item.Trim());
                if (!string.IsNullOrWhiteSpace(clean))
                {
                    blockedSet.Add(clean);
                }
            }
        }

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

                bool isBlocked = blockedSet.Contains(proc.ProcessName) || blockedSet.Contains(name);
                if (!isBlocked)
                {
                    foreach (var b in blockedSet)
                    {
                        if (name.StartsWith(b, StringComparison.OrdinalIgnoreCase) || b.StartsWith(name, StringComparison.OrdinalIgnoreCase))
                        {
                            isBlocked = true;
                            break;
                        }
                    }
                }

                if (isBlocked)
                {
                    detectedCaptureTools.Add(proc.ProcessName);
                    ShellLogger.Log(LogCategory.TamperDetected, $"Blocked screen recording / capture tool actively running: {proc.ProcessName} (PID: {proc.Id})", "ALERT", new Dictionary<string, object>
                    {
                        ["ProcessName"] = proc.ProcessName,
                        ["PID"] = proc.Id
                    });
                }
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Lifecycle, $"Error scanning running processes for remote/capture tools: {ex.Message}");
        }

        bool isVm = false;
        double vmConfidence = 0.0;
        string? vmDetails = null;

        if (checkVm)
        {
            try
            {
                var (isAllowed, errorMsg, result) = await VmPreflightGuard.CheckAsync(token);
                if (!isAllowed)
                {
                    isVm = true;
                    vmConfidence = result.ConfidencePercentage;
                    vmDetails = errorMsg;
                    ShellLogger.Security($"VM Environment detected! Confidence: {vmConfidence:F1}%, Hypervisor: {result.DominantVendor}", new Dictionary<string, object>
                    {
                        ["Confidence"] = vmConfidence,
                        ["Vendor"] = result.DominantVendor.ToString(),
                        ["TriggeredIndicators"] = result.TriggeredEvidence.Count()
                    });
                }
            }
            catch (Exception ex)
            {
                ShellLogger.Warn(LogCategory.Lifecycle, $"Error executing VM detection check: {ex.Message}");
            }
        }

        return new EnvironmentStatus(
            isMultiMonitor,
            monitorCount,
            isRemote,
            detectedTools,
            isVm,
            vmConfidence,
            vmDetails,
            detectedCaptureTools
        );
    }

    /// <summary>
    /// Synchronous convenience check for basic environment metrics.
    /// </summary>
    public static EnvironmentStatus CheckEnvironment(bool checkVm = false, IEnumerable<string>? blockedCaptureTools = null)
    {
        return CheckEnvironmentAsync(checkVm, blockedCaptureTools).GetAwaiter().GetResult();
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
