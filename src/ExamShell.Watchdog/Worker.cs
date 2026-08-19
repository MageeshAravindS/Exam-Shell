using System.Diagnostics;
using ExamShell.Core.Logging;

namespace ExamShell.Watchdog;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly string _targetExePath;
    private Process? _supervisedProcess;

    public Worker(ILogger<Worker> logger, IConfiguration configuration)
    {
        _logger = logger;
        var customPath = configuration.GetValue<string>("TargetAppPath");
        _targetExePath = !string.IsNullOrWhiteSpace(customPath) && File.Exists(customPath)
            ? customPath
            : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExamShell.App.exe");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("ExamShell Watchdog service active. Supervising: {TargetExePath}", _targetExePath);
        ShellLogger.Info(LogCategory.Watchdog, $"Watchdog service started. Target executable: {_targetExePath}");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                EnsureTargetRunning();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error while checking supervised shell process");
                ShellLogger.Error(LogCategory.Watchdog, $"Watchdog check error: {ex.Message}");
            }

            await Task.Delay(1500, stoppingToken);
        }

        ShellLogger.Info(LogCategory.Watchdog, "Watchdog service shutting down.");
    }

    private void EnsureTargetRunning()
    {
        // 1. Check if we already have an active process handle
        if (_supervisedProcess != null && !_supervisedProcess.HasExited)
        {
            return;
        }

        // 2. Check if any instance of ExamShell.App is running
        var existingProcesses = Process.GetProcessesByName("ExamShell.App");
        if (existingProcesses.Length > 0)
        {
            _supervisedProcess = existingProcesses[0];
            return;
        }

        // 3. Process is not running and we need to launch/relaunch (fail-closed)
        if (File.Exists(_targetExePath))
        {
            _logger.LogWarning("ExamShell.App is not running. Relaunching to ensure fail-closed security...");
            ShellLogger.Warn(LogCategory.Watchdog, "ExamShell.App process missing; initiating relaunch.");

            var startInfo = new ProcessStartInfo
            {
                FileName = _targetExePath,
                UseShellExecute = true,
                WindowStyle = ProcessWindowStyle.Maximized
            };

            _supervisedProcess = Process.Start(startInfo);
        }
        else
        {
            _logger.LogWarning("Supervised target executable not found at: {TargetExePath}", _targetExePath);
        }
    }
}
