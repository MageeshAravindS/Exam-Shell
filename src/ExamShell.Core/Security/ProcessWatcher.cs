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

    private ManagementEventWatcher? _wmiWatcher;
    private readonly bool _enabled;
    private readonly bool _dryRun;

    public ProcessWatcher(IEnumerable<string>? additionalWhitelist = null, bool enabled = true, bool dryRun = false)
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
    }

    public void Start()
    {
        if (!_enabled)
        {
            return;
        }

        try
        {
            var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
            _wmiWatcher = new ManagementEventWatcher(query);
            _wmiWatcher.EventArrived += OnProcessStarted;
            _wmiWatcher.Start();

            ShellLogger.Info(LogCategory.ProcessKill, $"Process watcher started (DryRun={_dryRun}).");
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.ProcessKill, $"Could not start WMI process watcher (falling back): {ex.Message}");
        }
    }

    public void Stop()
    {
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
            var nameWithoutExt = Path.GetFileNameWithoutExtension(processName);

            if (_whitelistedProcessNames.Contains(nameWithoutExt) || _whitelistedProcessNames.Contains(processName))
            {
                return;
            }

            ShellLogger.Security($"Unauthorized process spawn detected: {processName} (PID: {pid})", new Dictionary<string, object>
            {
                ["ProcessName"] = processName,
                ["PID"] = pid,
                ["Timestamp"] = DateTime.UtcNow
            });

            if (!_dryRun)
            {
                try
                {
                    var proc = Process.GetProcessById(pid);
                    proc.Kill(true);
                    ShellLogger.Info(LogCategory.ProcessKill, $"Terminated unauthorized process: {processName} (PID: {pid})");
                }
                catch (Exception killEx)
                {
                    ShellLogger.Warn(LogCategory.ProcessKill, $"Could not terminate PID {pid}: {killEx.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.ProcessKill, $"Error processing process event: {ex.Message}");
        }
    }

    public bool IsProcessWhitelisted(string processName)
    {
        var clean = Path.GetFileNameWithoutExtension(processName);
        return _whitelistedProcessNames.Contains(clean) || _whitelistedProcessNames.Contains(processName);
    }

    public void Dispose()
    {
        Stop();
    }
}
