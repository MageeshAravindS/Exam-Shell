using System.Text.Json;

namespace ExamShell.Core.Logging;

public enum LogCategory
{
    Lifecycle,
    Navigation,
    HookBlock,
    ProcessKill,
    FocusEnforcement,
    ConfigLoad,
    DebugMode,
    Watchdog,
    SecurityAlert,
    CaptureProtection,
    TamperDetected
}

public class LogEntry
{
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string Category { get; set; } = string.Empty;
    public string Level { get; set; } = "INFO";
    public string Message { get; set; } = string.Empty;
    public Dictionary<string, object>? Details { get; set; }
}

public static class ShellLogger
{
    private static readonly object LockObj = new();
    private static string? _logFilePath;

    public static string LogDirectory
    {
        get
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrEmpty(programData))
            {
                programData = AppDomain.CurrentDomain.BaseDirectory;
            }
            return Path.Combine(programData, "ExamShell", "Logs");
        }
    }

    public static string LogFilePath
    {
        get
        {
            if (_logFilePath == null)
            {
                var dir = LogDirectory;
                Directory.CreateDirectory(dir);
                _logFilePath = Path.Combine(dir, $"examshell-{DateTime.UtcNow:yyyyMMdd}.jsonl");
            }
            return _logFilePath;
        }
    }

    public static void Log(LogCategory category, string message, string level = "INFO", Dictionary<string, object>? details = null)
    {
        var entry = new LogEntry
        {
            Timestamp = DateTime.UtcNow,
            Category = category.ToString(),
            Level = level,
            Message = message,
            Details = details
        };

        var json = JsonSerializer.Serialize(entry);

        lock (LockObj)
        {
            try
            {
                File.AppendAllText(LogFilePath, json + Environment.NewLine);
            }
            catch
            {
                // Fallback to stderr/console if file write fails temporarily
                Console.Error.WriteLine($"[FALLBACK LOG] {json}");
            }
        }
    }

    public static void Info(LogCategory category, string message, Dictionary<string, object>? details = null)
        => Log(category, message, "INFO", details);

    public static void Warn(LogCategory category, string message, Dictionary<string, object>? details = null)
        => Log(category, message, "WARN", details);

    public static void Error(LogCategory category, string message, Dictionary<string, object>? details = null)
        => Log(category, message, "ERROR", details);

    public static void Security(string message, Dictionary<string, object>? details = null)
        => Log(LogCategory.SecurityAlert, message, "ALERT", details);
}
