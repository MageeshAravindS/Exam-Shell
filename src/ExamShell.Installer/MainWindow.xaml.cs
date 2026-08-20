using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Media;
using ExamShell.Core.Security;

namespace ExamShell.Installer;

[SupportedOSPlatform("windows")]
public partial class MainWindow : Window
{
    private static readonly string InstallDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "ExamShell"
    );

    private bool _isCompleted = false;

    public MainWindow()
    {
        InitializeComponent();
    }

    private async void OnActionButtonClick(object sender, RoutedEventArgs e)
    {
        if (_isCompleted)
        {
            LaunchInstalledApp();
            Close();
            return;
        }

        ActionButton.IsEnabled = false;
        CancelButton.IsEnabled = false;

        try
        {
            await RunInstallationWorkflowAsync();
        }
        catch (Exception ex)
        {
            StatusMessage.Text = $"Installation failed: {ex.Message}";
            StatusMessage.Foreground = new SolidColorBrush(Color.FromRgb(239, 68, 68));
            MessageBox.Show($"Installation error:\n{ex.Message}", "ExamShell Setup Error", MessageBoxButton.OK, MessageBoxImage.Error);
            ActionButton.IsEnabled = true;
            CancelButton.IsEnabled = true;
        }
    }

    private async Task RunInstallationWorkflowAsync()
    {
        Directory.CreateDirectory(InstallDirectory);
        var driverDir = Path.Combine(InstallDirectory, "driver");
        Directory.CreateDirectory(driverDir);

        // ==========================================
        // STEP 1: Install Interception Driver
        // ==========================================
        UpdateStep(1, StepState.InProgress, "Installing driver...");
        InstallProgressBar.Value = 15;
        StatusMessage.Text = "Registering Interception keyboard filter driver with Windows...";

        await Task.Run(() => ExtractAndInstallDriver(driverDir));
        UpdateStep(1, StepState.Completed, "Installed");
        InstallProgressBar.Value = 35;

        // ==========================================
        // STEP 2: Verify / Install WebView2 Runtime
        // ==========================================
        UpdateStep(2, StepState.InProgress, "Verifying WebView2...");
        StatusMessage.Text = "Checking Microsoft Edge WebView2 runtime availability...";

        var isWebView2Installed = WebView2Bootstrapper.IsWebView2Available();
        if (!isWebView2Installed)
        {
            StatusMessage.Text = "WebView2 runtime missing. Downloading and installing Microsoft Evergreen runtime...";
            var ok = await WebView2Bootstrapper.EnsureWebView2InstalledAsync(msg =>
            {
                Dispatcher.Invoke(() => StatusMessage.Text = msg);
            });

            if (!ok)
            {
                throw new InvalidOperationException("Failed to install Microsoft Edge WebView2 runtime.");
            }
            UpdateStep(2, StepState.Completed, "Installed");
        }
        else
        {
            UpdateStep(2, StepState.Completed, "Already Present");
        }
        InstallProgressBar.Value = 65;

        // ==========================================
        // STEP 3: Deploy Application Payload
        // ==========================================
        UpdateStep(3, StepState.InProgress, "Deploying files...");
        StatusMessage.Text = "Deploying ExamShell binaries and signed configuration...";

        await Task.Run(() => DeployApplicationFiles(InstallDirectory));
        UpdateStep(3, StepState.Completed, "Deployed");
        InstallProgressBar.Value = 85;

        // ==========================================
        // STEP 4: Create Desktop Shortcut
        // ==========================================
        UpdateStep(4, StepState.InProgress, "Creating shortcuts...");
        StatusMessage.Text = "Creating Desktop shortcuts...";

        await Task.Run(() => CreateShortcuts(InstallDirectory));
        UpdateStep(4, StepState.Completed, "Created");
        InstallProgressBar.Value = 100;

        // ==========================================
        // FINISHED
        // ==========================================
        _isCompleted = true;
        StatusMessage.Text = "ExamShell setup completed successfully! Ready to launch.";
        StatusMessage.Foreground = new SolidColorBrush(Color.FromRgb(34, 197, 94));

        ActionButton.Content = "Launch ExamShell";
        ActionButton.Background = new SolidColorBrush(Color.FromRgb(34, 197, 94));
        ActionButton.IsEnabled = true;
        CancelButton.Content = "Close";
        CancelButton.IsEnabled = true;
    }

    private void ExtractAndInstallDriver(string driverDir)
    {
        // Check for local driver files in same folder or extract from embedded resource
        var localDriverInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "driver", "install-interception.exe");
        var localDriverDll = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "driver", "interception.dll");

        var targetInstaller = Path.Combine(driverDir, "install-interception.exe");
        var targetDll = Path.Combine(driverDir, "interception.dll");

        if (File.Exists(localDriverInstaller) && File.Exists(localDriverDll))
        {
            File.Copy(localDriverInstaller, targetInstaller, true);
            File.Copy(localDriverDll, targetDll, true);
        }

        // Execute install-interception.exe /install
        if (File.Exists(targetInstaller))
        {
            var psi = new ProcessStartInfo
            {
                FileName = targetInstaller,
                Arguments = "/install",
                WorkingDirectory = driverDir,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            var proc = Process.Start(psi);
            proc?.WaitForExit(10000);
        }
    }

    private void DeployApplicationFiles(string targetDir)
    {
        var exePath = Environment.ProcessPath ?? Assembly.GetExecutingAssembly().Location;

        // 1. Check if payload is embedded as an overlay in the executable
        if (File.Exists(exePath))
        {
            try
            {
                using var stream = File.Open(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
                if (archive.Entries.Count > 0)
                {
                    archive.ExtractToDirectory(targetDir, overwriteFiles: true);
                    return;
                }
            }
            catch
            {
                // Not an overlay or invalid zip stream, proceed to fallback
            }
        }

        // 2. Fallback: Check for local Payload.zip alongside installer
        var localZip = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Payload.zip");
        if (File.Exists(localZip))
        {
            ZipFile.ExtractToDirectory(localZip, targetDir, overwriteFiles: true);
            return;
        }

        // 3. Fallback: Copy from local directory if running alongside release files
        var filesToCopy = new[]
        {
            "ExamShell.Watchdog.exe",
            "ExamShell.App.exe",
            "ExamShell.Cli.exe",
            "interception.dll",
            "ExamShellConfig.json",
            "Run-ExamShell.bat",
            "Run-DevMode.bat",
            "Run-VmMode.bat"
        };

        foreach (var file in filesToCopy)
        {
            var src = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, file);
            if (File.Exists(src))
            {
                var dest = Path.Combine(targetDir, file);
                File.Copy(src, dest, true);
            }
        }
    }

    private void CreateShortcuts(string installDir)
    {
        var targetExe = Path.Combine(installDir, "ExamShell.Watchdog.exe");
        var desktopPath = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var shortcutPath = Path.Combine(desktopPath, "ExamShell.lnk");

        CreateWindowsShortcut(targetExe, shortcutPath, "ExamShell Secure Exam Browser");

        // Also create common desktop shortcut if accessible
        try
        {
            var commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
            if (!string.IsNullOrWhiteSpace(commonDesktop) && Directory.Exists(commonDesktop))
            {
                var commonShortcut = Path.Combine(commonDesktop, "ExamShell.lnk");
                CreateWindowsShortcut(targetExe, commonShortcut, "ExamShell Secure Exam Browser");
            }
        }
        catch
        {
            // Ignore common desktop permission errors
        }
    }

    private static void CreateWindowsShortcut(string targetExePath, string shortcutPath, string description)
    {
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType != null)
            {
                dynamic shell = Activator.CreateInstance(shellType)!;
                dynamic shortcut = shell.CreateShortcut(shortcutPath);
                shortcut.TargetPath = targetExePath;
                shortcut.WorkingDirectory = Path.GetDirectoryName(targetExePath);
                shortcut.Description = description;
                shortcut.Save();
            }
        }
        catch
        {
            // Fallback via PowerShell
            var script = $"$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{shortcutPath}'); $s.TargetPath = '{targetExePath}'; $s.WorkingDirectory = '{Path.GetDirectoryName(targetExePath)}'; $s.Description = '{description}'; $s.Save()";
            Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"{script}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            })?.WaitForExit(5000);
        }
    }

    private void LaunchInstalledApp()
    {
        var targetExe = Path.Combine(InstallDirectory, "ExamShell.Watchdog.exe");
        if (File.Exists(targetExe))
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = targetExe,
                WorkingDirectory = InstallDirectory,
                UseShellExecute = true
            });
        }
    }

    private void UpdateStep(int stepNumber, StepState state, string statusText)
    {
        Dispatcher.Invoke(() =>
        {
            var (icon, text, color) = state switch
            {
                StepState.Pending => ("⚪", statusText, "#94A3B8"),
                StepState.InProgress => ("⏳", statusText, "#38BDF8"),
                StepState.Completed => ("✔", statusText, "#22C55E"),
                StepState.Failed => ("❌", statusText, "#EF4444"),
                _ => ("⚪", statusText, "#94A3B8")
            };

            var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(color));

            switch (stepNumber)
            {
                case 1:
                    Step1Icon.Text = icon;
                    Step1Status.Text = text;
                    Step1Status.Foreground = brush;
                    break;
                case 2:
                    Step2Icon.Text = icon;
                    Step2Status.Text = text;
                    Step2Status.Foreground = brush;
                    break;
                case 3:
                    Step3Icon.Text = icon;
                    Step3Status.Text = text;
                    Step3Status.Foreground = brush;
                    break;
                case 4:
                    Step4Icon.Text = icon;
                    Step4Status.Text = text;
                    Step4Status.Foreground = brush;
                    break;
            }
        });
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private enum StepState
    {
        Pending,
        InProgress,
        Completed,
        Failed
    }
}
