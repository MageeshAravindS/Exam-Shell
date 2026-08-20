using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public sealed class ProcessWatcher : IDisposable
{
    private readonly HashSet<string> _whitelistedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "ExamShell.App",
        "ExamShell.Watchdog",
        "ExamShell.Cli",
        "msedgewebview2",
        "explorer",
        "dwm",
        "csrss",
        "lsass",
        "services",
        "svchost",
        "smss",
        "wininit",
        "winlogon",
        "fontdrvhost",
        "taskhostw",
        "sihost",
        "ctfmon",
        "SearchHost",
        "StartMenuExperienceHost",
        "RuntimeBroker",
        "ApplicationFrameHost",
        "SystemSettings",
        "ShellExperienceHost"
    };

    private readonly HashSet<string> _blockedProcessNames = new(StringComparer.OrdinalIgnoreCase);

    private ManagementEventWatcher? _wmiWatcher;
    private CancellationTokenSource? _pollCts;
    private readonly bool _enabled;
    private readonly bool _dryRun;

    public ProcessWatcher(
        IEnumerable<string>? additionalWhitelist = null,
        IEnumerable<string>? blockedProcesses = null,
        bool enabled = true,
        bool dryRun = false)
    {
        _enabled = enabled;
        _dryRun = dryRun;

        if (additionalWhitelist != null)
        {
            foreach (var item in additionalWhitelist)
            {
                var clean = Path.GetFileNameWithoutExtension(item.Trim());
                if (!string.IsNullOrWhiteSpace(clean))
                {
                    _whitelistedProcessNames.Add(clean);
                }
            }
        }

        if (blockedProcesses != null)
        {
            foreach (var item in blockedProcesses)
            {
                var clean = Path.GetFileNameWithoutExtension(item.Trim());
                if (!string.IsNullOrWhiteSpace(clean))
                {
                    _blockedProcessNames.Add(clean);
                    _blockedProcessNames.Add(item.Trim());
                }
            }
        }
    }

    public void Start()
    {
        if (!_enabled)
        {
            return;
        }

        // 1. Start active polling loop (works without administrator privileges)
        _pollCts = new CancellationTokenSource();
        _ = Task.Run(() => PollingLoopAsync(_pollCts.Token));

        // 2. Start WMI trace (if administrator privileges are available)
        try
        {
            var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
            _wmiWatcher = new ManagementEventWatcher(query);
            _wmiWatcher.EventArrived += OnProcessStarted;
            _wmiWatcher.Start();

            ShellLogger.Info(LogCategory.ProcessKill, $"Process watcher started (DryRun={_dryRun}, BlockedRules={_blockedProcessNames.Count}).");
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.ProcessKill, $"WMI process start trace unavailable (using active polling fallback): {ex.Message}");
        }
    }

    public void Stop()
    {
        if (_pollCts != null)
        {
            _pollCts.Cancel();
            _pollCts.Dispose();
            _pollCts = null;
        }

        if (_wmiWatcher != null)
        {
            try
            {
                _wmiWatcher.Stop();
                _wmiWatcher.Dispose();
            }
            catch
            {
                // Ignore during disposal
            }
            _wmiWatcher = null;
            ShellLogger.Info(LogCategory.ProcessKill, "Process watcher stopped.");
        }
    }

    private async Task PollingLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var running = Process.GetProcesses();
                foreach (var proc in running)
                {
                    try
                    {
                        var name = proc.ProcessName;
                        if (IsProcessBlocked(name))
                        {
                            ShellLogger.Log(LogCategory.TamperDetected, $"Active blocked capture tool detected by ProcessWatcher: {name} (PID: {proc.Id})", "ALERT", new Dictionary<string, object>
                            {
                                ["ProcessName"] = name,
                                ["PID"] = proc.Id,
                                ["Timestamp"] = DateTime.UtcNow,
                                ["Type"] = "BlockedCaptureTool"
                            });

                            TerminateProcess(proc.Id, name, isTamper: true);
                        }
                    }
                    catch
                    {
                        // Process may have exited
                    }
                }
            }
            catch (Exception ex)
            {
                ShellLogger.Warn(LogCategory.ProcessKill, $"Polling cycle error: {ex.Message}");
            }

            try
            {
                await Task.Delay(500, token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void OnProcessStarted(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var processName = e.NewEvent.Properties["ProcessName"]?.Value?.ToString();
            var processIdObj = e.NewEvent.Properties["ProcessID"]?.Value;

            if (string.IsNullOrEmpty(processName) || processIdObj == null)
            {
                return;
            }

            var pid = Convert.ToInt32(processIdObj);

            // 1. Explicit Screen-Capture / Tamper Tool Block Check
            if (IsProcessBlocked(processName))
            {
                ShellLogger.Log(LogCategory.TamperDetected, $"Screen capture / unauthorized tool spawn detected: {processName} (PID: {pid})", "ALERT", new Dictionary<string, object>
                {
                    ["ProcessName"] = processName,
                    ["PID"] = pid,
                    ["Timestamp"] = DateTime.UtcNow,
                    ["Type"] = "BlockedCaptureTool"
                });

                TerminateProcess(pid, processName, isTamper: true);
                return;
            }

            // 2. Allowlist Check
            if (IsProcessWhitelisted(processName))
            {
                return;
            }

            ShellLogger.Security($"Unauthorized process spawn detected: {processName} (PID: {pid})", new Dictionary<string, object>
            {
                ["ProcessName"] = processName,
                ["PID"] = pid,
                ["Timestamp"] = DateTime.UtcNow
            });

            TerminateProcess(pid, processName, isTamper: false);
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.ProcessKill, $"Error processing process event: {ex.Message}");
        }
    }

    private void TerminateProcess(int pid, string processName, bool isTamper)
    {
        if (_dryRun)
        {
            return;
        }

        try
        {
            var proc = Process.GetProcessById(pid);
            proc.Kill(true);
            var cat = isTamper ? LogCategory.TamperDetected : LogCategory.ProcessKill;
            ShellLogger.Info(cat, $"Terminated process: {processName} (PID: {pid})");
        }
        catch (Exception killEx)
        {
            ShellLogger.Warn(LogCategory.ProcessKill, $"Could not terminate PID {pid}: {killEx.Message}");
        }
    }

    public bool IsProcessWhitelisted(string processName)
    {
        var clean = Path.GetFileNameWithoutExtension(processName);
        return _whitelistedProcessNames.Contains(clean) || _whitelistedProcessNames.Contains(processName);
    }

    public bool IsProcessBlocked(string processName)
    {
        var clean = Path.GetFileNameWithoutExtension(processName);
        if (_blockedProcessNames.Contains(clean) || _blockedProcessNames.Contains(processName))
        {
            return true;
        }

        // Prefix/synonym matching for common tools (e.g. obs, obs64, obs32)
        foreach (var blocked in _blockedProcessNames)
        {
            if (clean.Equals(blocked, StringComparison.OrdinalIgnoreCase) ||
                (clean.StartsWith("obs", StringComparison.OrdinalIgnoreCase) && blocked.StartsWith("obs", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    public void Dispose()
    {
        Stop();
    }
}
