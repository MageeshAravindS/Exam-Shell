using System.IO;
using System.Text;
using System.Windows;
using ExamShell.Core.Config;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;

namespace ExamShell.App;

public partial class App : Application
{
    private SingleInstanceGuard? _instanceGuard;
    private static readonly byte[] DevKey = Encoding.UTF8.GetBytes("ExamShell_Default_Dev_Key_2026!");

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 1. Enforce single instance
        _instanceGuard = new SingleInstanceGuard("ExamShell_Primary_Mutex");
        if (!_instanceGuard.IsSingleInstance)
        {
            MessageBox.Show("An instance of ExamShell is already running.", "ExamShell", MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }

        ShellLogger.Info(LogCategory.Lifecycle, "ExamShell application starting up.");

        // 2. Parse arguments
        bool isDevMode = false;
        bool allowVm = false;
        string? configPath = null;

        for (int i = 0; i < e.Args.Length; i++)
        {
            if (e.Args[i].Equals("--dev", StringComparison.OrdinalIgnoreCase))
            {
                isDevMode = true;
            }
            else if (e.Args[i].Equals("--allow-vm", StringComparison.OrdinalIgnoreCase) ||
                     e.Args[i].Equals("--skip-vm-check", StringComparison.OrdinalIgnoreCase))
            {
                allowVm = true;
            }
            else if (e.Args[i].Equals("--config", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
            {
                configPath = e.Args[++i];
            }
        }

#if DEBUG
        isDevMode = true;
#endif

        // 3. Load or generate configuration
        ExamShellConfig config;
        var activeConfigPath = configPath;
        if (string.IsNullOrWhiteSpace(activeConfigPath))
        {
            var cwdPath = Path.Combine(Directory.GetCurrentDirectory(), "ExamShellConfig.json");
            var baseDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExamShellConfig.json");
            if (File.Exists(cwdPath))
            {
                activeConfigPath = cwdPath;
            }
            else if (File.Exists(baseDir))
            {
                activeConfigPath = baseDir;
            }
            else
            {
                activeConfigPath = cwdPath;
            }
        }

        if (File.Exists(activeConfigPath))
        {
            var (success, loadedConfig, error) = ConfigService.LoadAndVerify(activeConfigPath, DevKey);
            if (!success && !isDevMode)
            {
                ShellLogger.Error(LogCategory.ConfigLoad, $"Configuration verification failed: {error}");
                MessageBox.Show($"Failed to verify exam configuration.\n{error}", "Security Error", MessageBoxButton.OK, MessageBoxImage.Error);
                Shutdown(2);
                return;
            }

            config = loadedConfig ?? ExamShellConfig.CreateDefault();
            ShellLogger.Info(LogCategory.ConfigLoad, $"Loaded configuration from {activeConfigPath}");
        }
        else
        {
            ShellLogger.Warn(LogCategory.ConfigLoad, $"Config not found at {activeConfigPath}. Initializing default config.");
            config = ExamShellConfig.CreateDefault();
            ConfigService.SaveAndSign(config, activeConfigPath, DevKey);
        }

        // 4. Launch main window
        var mainWindow = new MainWindow(config, isDevMode, allowVm);
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _instanceGuard?.Dispose();
        base.OnExit(e);
    }
}
