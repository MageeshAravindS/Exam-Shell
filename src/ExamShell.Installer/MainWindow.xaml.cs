using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using ExamShell.Core.Security;

namespace ExamShell.Installer;

[SupportedOSPlatform("windows")]
public partial class MainWindow : Window
{
    private const string UninstallRegKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExamShell";

    private static readonly string InstallDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "ExamShell"
    );

    private readonly bool _isUninstallMode;
    private bool _isCompleted = false;

    public MainWindow()
    {
        InitializeComponent();

        var args = Environment.GetCommandLineArgs();
        var exeName = Path.GetFileName(Environment.ProcessPath ?? "").ToLowerInvariant();

        _isUninstallMode = args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase) ||
                                         a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase) ||
                                         a.Equals("-u", StringComparison.OrdinalIgnoreCase)) ||
                           exeName.Contains("uninstall");

        if (_isUninstallMode)
        {
            ConfigureUninstallUi();
        }
    }

    private void ConfigureUninstallUi()
    {
        Title = "ExamShell Uninstaller";
        HeaderEmoji.Text = "🗑️";
        HeaderIconBorder.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
        HeaderTitle.Text = "ExamShell Uninstallation";
        HeaderSubtitle.Text = "Completely remove ExamShell, drivers, and desktop shortcuts";

        Step1Title.Text = "Step 1: Uninstall Interception Kernel Driver";
        Step1Desc.Text = "Unregisters the low-level keyboard filter driver";

        Step2Title.Text = "Step 2: Remove Desktop & Start Menu Shortcuts";
        Step2Desc.Text = "Deletes ExamShell shortcuts";

        Step3Title.Text = "Step 3: Remove Application Binaries";
        Step3Desc.Text = "Removes files from Program Files\\ExamShell";

        Step4Title.Text = "Step 4: Cleanup Registry & Session Cache";
        Step4Desc.Text = "Cleans lingering exam configurations and session traces";

        ActionButton.Content = "Uninstall ExamShell";
        ActionButton.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
        StatusMessage.Text = "Ready to completely remove ExamShell from this computer.";
    }

    private async void OnActionButtonClick(object sender, RoutedEventArgs e)
    {
        if (_isCompleted)
        {
            if (!_isUninstallMode)
            {
                TriggerSystemRestart();
            }
            Close();
            return;
        }

        ActionButton.IsEnabled = false;
        SecondaryButton.IsEnabled = false;

        try
        {
            if (_isUninstallMode)
            {
                await RunUninstallationWorkflowAsync();
            }
            else
            {
                await RunInstallationWorkflowAsync();
            }
        }
        catch (Exception ex)
        {
            StatusMessage.Text = $"Operation failed: {ex.Message}";
            StatusMessage.Foreground = new SolidColorBrush(Color.FromRgb(239, 68, 68));
            MessageBox.Show($"Error:\n{ex.Message}", "ExamShell Wizard Error", MessageBoxButton.OK, MessageBoxImage.Error);
            ActionButton.IsEnabled = true;
            SecondaryButton.IsEnabled = true;
        }
    }

    private void OnSecondaryButtonClick(object sender, RoutedEventArgs e)
    {
        Close();
    }

    // =========================================================================
    // INSTALLATION FLOW
    // =========================================================================
    private async Task RunInstallationWorkflowAsync()
    {
        Directory.CreateDirectory(InstallDirectory);
        var driverDir = Path.Combine(InstallDirectory, "driver");
        Directory.CreateDirectory(driverDir);

        // STEP 1: Deploy Application Files & Drivers
        UpdateStep(3, StepState.InProgress, "Extracting payload...");
        InstallProgressBar.Value = 10;
        StatusMessage.Text = "Extracting ExamShell application binaries, drivers, and configuration...";

        await Task.Run(() => DeployApplicationFiles(InstallDirectory));
        UpdateStep(3, StepState.Completed, "Deployed");
        InstallProgressBar.Value = 35;

        // STEP 2: Install Interception Kernel Driver
        UpdateStep(1, StepState.InProgress, "Installing driver...");
        InstallProgressBar.Value = 45;
        StatusMessage.Text = "Registering Interception keyboard filter driver with Windows...";

        await Task.Run(() => InstallDriver(driverDir));
        UpdateStep(1, StepState.Completed, "Installed");
        InstallProgressBar.Value = 65;

        // STEP 3: Verify / Install WebView2 Runtime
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

        // STEP 4: Create Desktop & Start Menu Shortcuts & Register Uninstaller
        UpdateStep(4, StepState.InProgress, "Creating shortcuts...");
        StatusMessage.Text = "Creating Desktop shortcuts and registering uninstaller...";

        await Task.Run(() =>
        {
            CreateShortcuts(InstallDirectory);
            RegisterControlPanelUninstaller(InstallDirectory);
        });
        UpdateStep(4, StepState.Completed, "Created");
        InstallProgressBar.Value = 100;

        // FINISHED: Prompt for System Restart
        _isCompleted = true;
        StatusMessage.Text = "Installation complete! A system restart is required for the kernel driver to engage.";
        StatusMessage.Foreground = new SolidColorBrush(Color.FromRgb(245, 158, 11));

        RestartAlertBox.Visibility = Visibility.Visible;

        ActionButton.Content = "Restart Now (Recommended)";
        ActionButton.Background = new SolidColorBrush(Color.FromRgb(217, 119, 6));
        ActionButton.IsEnabled = true;

        SecondaryButton.Content = "Restart Later";
        SecondaryButton.IsEnabled = true;
    }

    // =========================================================================
    // UNINSTALLATION FLOW
    // =========================================================================
    private async Task RunUninstallationWorkflowAsync()
    {
        var driverDir = Path.Combine(InstallDirectory, "driver");

        // Terminate any running ExamShell processes before deleting
        KillRunningExamShellProcesses();

        // STEP 1: Uninstall Interception Driver
        UpdateStep(1, StepState.InProgress, "Uninstalling driver...");
        InstallProgressBar.Value = 25;
        StatusMessage.Text = "Unregistering Interception filter driver...";

        await Task.Run(() => UninstallDriver(driverDir));
        UpdateStep(1, StepState.Completed, "Uninstalled");
        InstallProgressBar.Value = 50;

        // STEP 2: Remove Shortcuts
        UpdateStep(2, StepState.InProgress, "Removing shortcuts...");
        StatusMessage.Text = "Removing Desktop shortcuts...";

        await Task.Run(RemoveShortcuts);
        UpdateStep(2, StepState.Completed, "Removed");
        InstallProgressBar.Value = 75;

        // STEP 3: Remove Application Files
        UpdateStep(3, StepState.InProgress, "Removing files...");
        StatusMessage.Text = "Removing files from Program Files\\ExamShell...";

        await Task.Run(() => RemoveApplicationFiles(InstallDirectory));
        UpdateStep(3, StepState.Completed, "Removed");
        InstallProgressBar.Value = 90;

        // STEP 4: Cleanup Registry
        UpdateStep(4, StepState.InProgress, "Cleaning registry...");
        await Task.Run(UnregisterControlPanelUninstaller);
        UpdateStep(4, StepState.Completed, "Cleaned");
        InstallProgressBar.Value = 100;

        _isCompleted = true;
        StatusMessage.Text = "ExamShell has been completely uninstalled. A restart is recommended to unload the driver.";
        StatusMessage.Foreground = new SolidColorBrush(Color.FromRgb(34, 197, 94));

        RestartAlertBox.Visibility = Visibility.Visible;
        RestartAlertHeader.Text = "⚠️ Driver Uninstalled";
        RestartAlertMessage.Text = "The keyboard filter driver has been unregistered. Please restart your computer to complete driver removal.";

        ActionButton.Content = "Restart Now";
        ActionButton.Background = new SolidColorBrush(Color.FromRgb(217, 119, 6));
        ActionButton.IsEnabled = true;

        SecondaryButton.Content = "Close";
        SecondaryButton.IsEnabled = true;
    }

    private void DeployApplicationFiles(string targetDir)
    {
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
            }
        }
        else
        {
            var localZip = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Payload.zip");
            if (File.Exists(localZip))
            {
                ZipFile.ExtractToDirectory(localZip, targetDir, overwriteFiles: true);
            }
        }

        // Copy current installer to C:\Program Files\ExamShell\Uninstall-ExamShell.exe for Control Panel
        try
        {
            var currentExe = Environment.ProcessPath ?? Assembly.GetExecutingAssembly().Location;
            if (File.Exists(currentExe))
            {
                var uninstallerPath = Path.Combine(targetDir, "Uninstall-ExamShell.exe");
                File.Copy(currentExe, uninstallerPath, true);
            }
        }
        catch
        {
            // Ignore if copy fails
        }
    }

    private void InstallDriver(string driverDir)
    {
        var targetInstaller = Path.Combine(driverDir, "install-interception.exe");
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

    private void UninstallDriver(string driverDir)
    {
        var targetInstaller = Path.Combine(driverDir, "install-interception.exe");
        if (File.Exists(targetInstaller))
        {
            var psi = new ProcessStartInfo
            {
                FileName = targetInstaller,
                Arguments = "/uninstall",
                WorkingDirectory = driverDir,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            var proc = Process.Start(psi);
            proc?.WaitForExit(10000);
        }
    }

    private void RegisterControlPanelUninstaller(string installDir)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(UninstallRegKey);
            if (key != null)
            {
                var uninstallerExe = Path.Combine(installDir, "Uninstall-ExamShell.exe");
                var watchdogExe = Path.Combine(installDir, "ExamShell.Watchdog.exe");

                key.SetValue("DisplayName", "ExamShell Secure Exam Browser");
                key.SetValue("DisplayVersion", "1.0.0");
                key.SetValue("Publisher", "ExamShell");
                key.SetValue("InstallLocation", installDir);
                key.SetValue("UninstallString", $"\"{uninstallerExe}\" --uninstall");
                key.SetValue("QuietUninstallString", $"\"{uninstallerExe}\" --uninstall /quiet");
                key.SetValue("DisplayIcon", $"{watchdogExe},0");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                key.SetValue("EstimatedSize", 230000, RegistryValueKind.DWord);
            }
        }
        catch
        {
            // Ignore registry write permissions if non-elevated
        }
    }

    private void UnregisterControlPanelUninstaller()
    {
        try
        {
            Registry.LocalMachine.DeleteSubKeyTree(UninstallRegKey, false);
        }
        catch
        {
            // Ignore if key doesn't exist
        }
    }

    private void KillRunningExamShellProcesses()
    {
        var processNames = new[] { "ExamShell.App", "ExamShell.Watchdog", "ExamShell.Cli" };
        foreach (var name in processNames)
        {
            try
            {
                foreach (var proc in Process.GetProcessesByName(name))
                {
                    try
                    {
                        proc.Kill();
                        proc.WaitForExit(2000);
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }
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

    private void RemoveShortcuts()
    {
        try
        {
            var desktopPath = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            var userShortcut = Path.Combine(desktopPath, "ExamShell.lnk");
            if (File.Exists(userShortcut)) File.Delete(userShortcut);

            var commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
            if (!string.IsNullOrWhiteSpace(commonDesktop))
            {
                var commonShortcut = Path.Combine(commonDesktop, "ExamShell.lnk");
                if (File.Exists(commonShortcut)) File.Delete(commonShortcut);
            }
        }
        catch
        {
            // Ignore shortcut deletion errors
        }
    }

    private void RemoveApplicationFiles(string installDir)
    {
        if (!Directory.Exists(installDir)) return;

        // Try direct deletion first
        try
        {
            foreach (var file in Directory.GetFiles(installDir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                    File.Delete(file);
                }
                catch
                {
                }
            }

            Directory.Delete(installDir, true);
        }
        catch
        {
            // If any file was locked, invoke PowerShell worker to force delete after process release
            try
            {
                var purgeScript = $"Start-Sleep -Milliseconds 800; Remove-Item -Path '{installDir}' -Recurse -Force -ErrorAction SilentlyContinue";
                Process.Start(new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -Command \"{purgeScript}\"",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }
            catch
            {
            }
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

    private static void TriggerSystemRestart()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "shutdown.exe",
                Arguments = "/r /t 5 /c \"Restarting Windows to engage ExamShell keyboard security driver...\"",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            Process.Start(psi);
        }
        catch
        {
            // Ignore shutdown execution errors
        }
    }

    private void UpdateStep(int stepNumber, StepState state, string statusText)
    {
        Dispatcher.Invoke(() =>
        {
            var (icon, text, textColor, badgeBgColor) = state switch
            {
                StepState.Pending => ("⚪", statusText, "#64748B", "#F1F5F9"),
                StepState.InProgress => ("⏳", statusText, "#7C3AED", "#EDE9FE"),
                StepState.Completed => ("✔", statusText, "#059669", "#D1FAE5"),
                StepState.Failed => ("❌", statusText, "#DC2626", "#FEE2E2"),
                _ => ("⚪", statusText, "#64748B", "#F1F5F9")
            };

            var textBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(textColor));
            var badgeBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(badgeBgColor));

            switch (stepNumber)
            {
                case 1:
                    Step1Icon.Text = icon;
                    Step1Status.Text = text;
                    Step1Status.Foreground = textBrush;
                    Step1Badge.Background = badgeBrush;
                    break;
                case 2:
                    Step2Icon.Text = icon;
                    Step2Status.Text = text;
                    Step2Status.Foreground = textBrush;
                    Step2Badge.Background = badgeBrush;
                    break;
                case 3:
                    Step3Icon.Text = icon;
                    Step3Status.Text = text;
                    Step3Status.Foreground = textBrush;
                    Step3Badge.Background = badgeBrush;
                    break;
                case 4:
                    Step4Icon.Text = icon;
                    Step4Status.Text = text;
                    Step4Status.Foreground = textBrush;
                    Step4Badge.Background = badgeBrush;
                    break;
            }
        });
    }

    private enum StepState
    {
        Pending,
        InProgress,
        Completed,
        Failed
    }
}
