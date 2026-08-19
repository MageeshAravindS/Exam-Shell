using System.Diagnostics;
using System.Runtime.Versioning;
using ExamShell.Core.Config;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public class DebugAppLauncher
{
    private readonly JobObjectManager _jobManager;

    public DebugAppLauncher(JobObjectManager jobManager)
    {
        _jobManager = jobManager;
    }

    public record LaunchResult(bool Success, string Message, Process? Process);

    /// <summary>
    /// Verifies path and SHA-256 hash (if specified) and launches the auxiliary app assigned to the Job Object sandbox.
    /// </summary>
    public LaunchResult LaunchApp(DebugAppEntry entry)
    {
        ShellLogger.Info(LogCategory.DebugMode, $"Attempting to launch debug auxiliary app: {entry.Name} ({entry.Path})");

        // 1. Verify existence
        if (!File.Exists(entry.Path))
        {
            var msg = $"Executable not found at path: {entry.Path}";
            ShellLogger.Warn(LogCategory.DebugMode, msg);
            return new LaunchResult(false, msg, null);
        }

        // 2. Verify SHA-256 hash if configured
        if (!string.IsNullOrWhiteSpace(entry.Sha256))
        {
            var actualHash = ConfigService.ComputeFileSha256(entry.Path);
            if (!actualHash.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                var msg = $"Hash verification failed for {entry.Name}! Configured: {entry.Sha256}, Actual: {actualHash}";
                ShellLogger.Security(msg, new Dictionary<string, object>
                {
                    ["AppName"] = entry.Name,
                    ["Path"] = entry.Path,
                    ["ExpectedHash"] = entry.Sha256,
                    ["ActualHash"] = actualHash
                });
                return new LaunchResult(false, msg, null);
            }
            ShellLogger.Info(LogCategory.DebugMode, $"SHA-256 hash verified successfully for {entry.Name}.");
        }

        // 3. Launch process at standard integrity level
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = entry.Path,
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(entry.Path) ?? string.Empty
            };

            var proc = Process.Start(startInfo);
            if (proc != null)
            {
                _jobManager.AssignProcess(proc);
                ShellLogger.Info(LogCategory.DebugMode, $"Successfully spawned and sandboxed {entry.Name} (PID: {proc.Id})");
                return new LaunchResult(true, $"Launched {entry.Name}", proc);
            }

            return new LaunchResult(false, $"Failed to launch {entry.Name}.", null);
        }
        catch (Exception ex)
        {
            var msg = $"Error launching {entry.Name}: {ex.Message}";
            ShellLogger.Error(LogCategory.DebugMode, msg);
            return new LaunchResult(false, msg, null);
        }
    }
}
