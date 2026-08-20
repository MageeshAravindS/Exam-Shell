using System.Diagnostics;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public static class ExplorerGuard
{
    private static readonly object LockObj = new();

    /// <summary>
    /// Forcefully terminates all running explorer.exe processes.
    /// </summary>
    public static void KillExplorer()
    {
        lock (LockObj)
        {
            try
            {
                var explorers = Process.GetProcessesByName("explorer");
                if (explorers.Length > 0)
                {
                    foreach (var proc in explorers)
                    {
                        try
                        {
                            proc.Kill();
                            proc.WaitForExit(1000);
                            ShellLogger.Info(LogCategory.Lifecycle, $"Terminated explorer.exe process (PID: {proc.Id})");
                        }
                        catch (Exception ex)
                        {
                            ShellLogger.Warn(LogCategory.Lifecycle, $"Could not terminate explorer.exe (PID: {proc.Id}): {ex.Message}");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                ShellLogger.Error(LogCategory.Lifecycle, $"Error scanning for explorer.exe: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Starts a background suppression loop that continuously terminates explorer.exe as long as the shell is active.
    /// </summary>
    public static Task StartSuppressionLoopAsync(Func<bool> isShellActive, CancellationToken stoppingToken)
    {
        return Task.Run(async () =>
        {
            ShellLogger.Info(LogCategory.Lifecycle, "Explorer suppression loop started.");

            while (!stoppingToken.IsCancellationRequested && isShellActive())
            {
                try
                {
                    var explorers = Process.GetProcessesByName("explorer");
                    if (explorers.Length > 0)
                    {
                        KillExplorer();
                    }
                }
                catch (Exception ex)
                {
                    ShellLogger.Warn(LogCategory.Lifecycle, $"Error during explorer suppression cycle: {ex.Message}");
                }

                await Task.Delay(1000, stoppingToken);
            }

            ShellLogger.Info(LogCategory.Lifecycle, "Explorer suppression loop concluded.");
        }, stoppingToken);
    }

    /// <summary>
    /// Relaunches explorer.exe to restore the standard Windows desktop.
    /// </summary>
    public static void RestartExplorer()
    {
        lock (LockObj)
        {
            try
            {
                var existing = Process.GetProcessesByName("explorer");
                if (existing.Length == 0)
                {
                    var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    var explorerPath = Path.Combine(winDir, "explorer.exe");
                    if (File.Exists(explorerPath))
                    {
                        var startInfo = new ProcessStartInfo
                        {
                            FileName = explorerPath,
                            UseShellExecute = true,
                            WorkingDirectory = winDir
                        };
                        Process.Start(startInfo);
                        ShellLogger.Info(LogCategory.Lifecycle, "Restarted explorer.exe to restore Windows desktop.");
                    }
                }
            }
            catch (Exception ex)
            {
                ShellLogger.Error(LogCategory.Lifecycle, $"Failed to restart explorer.exe: {ex.Message}");
            }
        }
    }
}
