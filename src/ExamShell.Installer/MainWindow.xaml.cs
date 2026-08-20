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
        // STEP 1: Deploy Application Files & Drivers
        // ==========================================
        UpdateStep(3, StepState.InProgress, "Extracting payload...");
        InstallProgressBar.Value = 10;
        StatusMessage.Text = "Extracting ExamShell application binaries, drivers, and configuration...";

        await Task.Run(() => DeployApplicationFiles(InstallDirectory));
        UpdateStep(3, StepState.Completed, "Deployed");
        InstallProgressBar.Value = 35;

        // ==========================================
        // STEP 2: Install Interception Kernel Driver
        // ==========================================
        UpdateStep(1, StepState.InProgress, "Installing driver...");
        InstallProgressBar.Value = 45;
        StatusMessage.Text = "Registering Interception keyboard filter driver with Windows...";

        await Task.Run(() => InstallDriver(driverDir));
        UpdateStep(1, StepState.Completed, "Installed");
        InstallProgressBar.Value = 65;

        // ==========================================
        // STEP 3: Verify / Install WebView2 Runtime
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
        InstallProgressBar.Value = 85;

        // ==========================================
        // STEP 4: Create Desktop & Start Menu Shortcuts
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

    private void DeployApplicationFiles(string targetDir)
    {
        // 1. Try extracting from embedded resource
        var assembly = Assembly.GetExecutingAssembly();
        var resourceNames = assembly.GetManifestResourceNames();
        var zipResourceName = resourceNames.FirstOrDefault(n => n.EndsWith("Payload.zip", StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrEmpty(zipResourceName))
        {
            using var resourceStream = assembly.GetManifestResourceStream(zipResourceName);
            if (resourceStream != null)
            {
                using var archive = new ZipArchive(resourceStream, ZipArchiveMode.Read);
                archive.ExtractToDirectory(targetDir, overwriteFiles: true);
                return;
            }
        }

        // 2. Try extracting from Payload.zip alongside installer
        var localZip = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Payload.zip");
        if (File.Exists(localZip))
        {
            ZipFile.ExtractToDirectory(localZip, targetDir, overwriteFiles: true);
            return;
        }

        // 3. Fallback: Copy all files from local directory if running unpacked
        var localFiles = Directory.GetFiles(AppDomain.CurrentDomain.BaseDirectory);
        foreach (var file in localFiles)
        {
            var fileName = Path.GetFileName(file);
            if (!fileName.Equals("ExamShell-Setup.exe", StringComparison.OrdinalIgnoreCase) &&
                !fileName.Equals("ExamShell.Installer.exe", StringComparison.OrdinalIgnoreCase))
            {
                var dest = Path.Combine(targetDir, fileName);
                File.Copy(file, dest, true);
            }
        }

        var localDriverDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "driver");
        if (Directory.Exists(localDriverDir))
        {
            var targetDriverDir = Path.Combine(targetDir, "driver");
            Directory.CreateDirectory(targetDriverDir);
            foreach (var file in Directory.GetFiles(localDriverDir))
            {
                var dest = Path.Combine(targetDriverDir, Path.GetFileName(file));
                File.Copy(file, dest, true);
            }
        }
    }

    private void InstallDriver(string driverDir)
    {
        var targetInstaller = Path.Combine(driverDir, "install-interception.exe");

        if (!File.Exists(targetInstaller))
        {
            // Fallback check in parent or local dir
            var localDriverInstaller = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "driver", "install-interception.exe");
            if (File.Exists(localDriverInstaller))
            {
                File.Copy(localDriverInstaller, targetInstaller, true);
                var localDriverDll = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "driver", "interception.dll");
                if (File.Exists(localDriverDll))
                {
                    File.Copy(localDriverDll, Path.Combine(driverDir, "interception.dll"), true);
                }
            }
        }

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

    private void CreateShortcuts(string installDir)
    {
        var targetExe = Path.Combine(installDir, "ExamShell.Watchdog.exe");
        var desktopPath = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var shortcutPath = Path.Combine(desktopPath, "ExamShell.lnk");

        CreateWindowsShortcut(targetExe, shortcutPath, "ExamShell Secure Exam Browser");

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
