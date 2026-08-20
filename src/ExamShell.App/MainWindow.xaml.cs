using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using ExamShell.Core.Config;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;

namespace ExamShell.App;

public partial class MainWindow : Window
{
    private readonly ExamShellConfig _config;
    private readonly DomainMatcher _domainMatcher;
    private readonly string _sessionId;
    private readonly string _sessionDataPath;
    private readonly bool _isDevModeAllowed;
    private readonly bool _allowVm;
    private CoreWebView2Environment? _webViewEnvironment;

    // Security Monitors (M4 & M6)
    private LowLevelKeyboardHook? _keyboardHook;
    private ForegroundWindowLock? _foregroundLock;
    private ProcessWatcher? _processWatcher;
    private JobObjectManager? _jobObjectManager;
    private DebugAppLauncher? _debugAppLauncher;

    public MainWindow(ExamShellConfig config, bool isDevMode = false, bool allowVm = false)
    {
        InitializeComponent();
        _config = config;
        _isDevModeAllowed = isDevMode || config.DebugMode;
        _allowVm = allowVm;
        _sessionId = Guid.NewGuid().ToString("N");
        _domainMatcher = new DomainMatcher(_config.PrimaryUrl, _config.AllowedAuthDomains);

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _sessionDataPath = Path.Combine(localAppData, "ExamShell", "Sessions", _sessionId);

        SourceInitialized += OnWindowSourceInitialized;

        if (_config.DebugMode)
        {
            DebugBarGrid.Visibility = Visibility.Visible;
            ShellLogger.Warn(LogCategory.DebugMode, "ExamShell launched with DebugMode active.");
        }
    }

    private bool _isCaptureProtectionFailed = false;

    private void OnWindowSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            CaptureProtection.ApplyToWindowAndChildren(hwnd);
            CaptureProtection.AttachDisplayChangeHook(this);

            var verified = CaptureProtection.Verify(hwnd, out var affinity);
            if (!verified)
            {
                ShellLogger.Warn(LogCategory.CaptureProtection, $"Capture protection verification returned unverified (Affinity=0x{affinity:X}). Mode={_config.CaptureProtection.Mode}");
                if (_config.CaptureProtection.Mode.Equals("block", StringComparison.OrdinalIgnoreCase) && !_isDevModeAllowed)
                {
                    _isCaptureProtectionFailed = true;
                }
            }
        }
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        ShellLogger.Info(LogCategory.Lifecycle, $"Window loaded. Initializing session {_sessionId}...");

        // Ensure display affinity applied across hierarchy
        var hwnd = new WindowInteropHelper(this).Handle;
        CaptureProtection.ApplyToWindowAndChildren(hwnd);

        // 1. Check environment security requirements
        if (!await ValidateEnvironmentAsync())
        {
            return;
        }

        // 2. Initialize low-level OS security hooks & Job Object sandbox (M4/M6)
        InitializeSecurityMonitors();

        // 3. Populate debug app launcher toolbar if in debug mode
        if (_config.DebugMode)
        {
            PopulateDebugAppButtons();
        }

        // 4. Initialize WebView2 browser environment (M2/M3/M7)
        await InitializeBrowserAsync();
    }

    private async Task<bool> ValidateEnvironmentAsync()
    {
        StatusText.Text = "Verifying physical hardware security environment...";

        if (_isCaptureProtectionFailed && !_isDevModeAllowed)
        {
            ShowViolation("Hardware display-affinity capture protection failed to initialize. Screen recording prevention could not be verified on this graphics driver or OS version.");
            return false;
        }

        var status = await EnvironmentGuard.CheckEnvironmentAsync(
            checkVm: !_allowVm && !_isDevModeAllowed,
            blockedCaptureTools: _config.CaptureProtection.BlockedProcessNames
        );

        if (status.IsVirtualMachine && !_allowVm && !_isDevModeAllowed)
        {
            ShowViolation(status.VmDetails ?? "Virtual Machine Environment detected. Exams must be taken on physical bare-metal hardware.");
            return false;
        }

        if (_config.SingleMonitorOnly && status.IsMultiMonitor && !_isDevModeAllowed)
        {
            ShowViolation($"Multiple displays detected ({status.MonitorCount} screens). Only single-monitor setups are permitted for exams. Please disconnect secondary monitors.");
            return false;
        }

        if (status.IsRemoteSession && !_isDevModeAllowed)
        {
            ShowViolation("Remote Desktop (RDP) session detected. Exams must be taken directly on physical hardware.");
            return false;
        }

        if (status.DetectedRemoteTools.Count > 0 && !_isDevModeAllowed)
        {
            var tools = string.Join(", ", status.DetectedRemoteTools);
            ShowViolation($"Prohibited remote access / screen-sharing software detected: {tools}. Please close these applications before continuing.");
            return false;
        }

        if (status.DetectedBlockedCaptureTools.Count > 0)
        {
            var tools = string.Join(", ", status.DetectedBlockedCaptureTools);
            ShowViolation($"Prohibited screen recording / capture software detected: {tools}. Please close OBS / recording tools to continue.");
            return false;
        }

        ViolationOverlay.Visibility = Visibility.Collapsed;
        return true;
    }

    private void ShowViolation(string message)
    {
        ShellLogger.Security($"Environment validation failed: {message}");
        ViolationDetailsText.Text = message;
        ViolationOverlay.Visibility = Visibility.Visible;
    }

    private async void OnRetryEnvironmentClick(object sender, RoutedEventArgs e)
    {
        if (await ValidateEnvironmentAsync())
        {
            InitializeSecurityMonitors();
            _ = InitializeBrowserAsync();
        }
    }

    private void InitializeSecurityMonitors()
    {
        try
        {
            // Job Object manager for auxiliary processes
            _jobObjectManager = new JobObjectManager("ExamShell_Sandbox_Job");
            _debugAppLauncher = new DebugAppLauncher(_jobObjectManager);

            // Low-level keyboard hook
            _keyboardHook = new LowLevelKeyboardHook(passiveLogOnly: _isDevModeAllowed);
            _keyboardHook.Install();

            // Foreground window lock
            var hwnd = new WindowInteropHelper(this).Handle;
            _foregroundLock = new ForegroundWindowLock(hwnd, isActive: !_isDevModeAllowed);
            _foregroundLock.Start();

            // Process supervisor (actively terminates capture tools)
            var allowedAppNames = _config.DebugAllowedApps.Select(a => a.Name).ToList();
            _processWatcher = new ProcessWatcher(
                additionalWhitelist: allowedAppNames,
                blockedProcesses: _config.CaptureProtection.BlockedProcessNames,
                enabled: true,
                dryRun: false
            );
            _processWatcher.Start();

            // Optional USB storage block
            if (_config.BlockUsbStorage && !_isDevModeAllowed)
            {
                EnvironmentGuard.SetUsbStorageBlocked(true);
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Lifecycle, $"Error initializing security monitors: {ex.Message}");
        }
    }

    private void PopulateDebugAppButtons()
    {
        foreach (var app in _config.DebugAllowedApps)
        {
            var btn = new Button
            {
                Content = $"▶ {app.Name}",
                Background = new SolidColorBrush(Color.FromRgb(30, 41, 59)),
                Foreground = new SolidColorBrush(Color.FromRgb(241, 245, 249)),
                BorderThickness = new Thickness(1),
                BorderBrush = new SolidColorBrush(Color.FromRgb(71, 85, 105)),
                Padding = new Thickness(10, 4, 10, 4),
                Margin = new Thickness(0, 0, 8, 0),
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Tag = app
            };

            btn.Click += (s, ev) =>
            {
                if (btn.Tag is DebugAppEntry entry && _debugAppLauncher != null)
                {
                    var result = _debugAppLauncher.LaunchApp(entry);
                    if (!result.Success)
                    {
                        MessageBox.Show(result.Message, "Launch Error", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
            };

            DebugAppButtonPanel.Children.Add(btn);
        }
    }

    private async Task InitializeBrowserAsync()
    {
        StatusText.Text = "Initializing secure browser environment...";
        try
        {
            if (!WebView2Bootstrapper.IsWebView2Available())
            {
                StatusText.Text = "Installing Microsoft Edge WebView2 runtime...";
                var installed = await WebView2Bootstrapper.EnsureWebView2InstalledAsync(msg => StatusText.Text = msg);
                if (!installed)
                {
                    StatusText.Text = "Failed to install Microsoft Edge WebView2 runtime. Please contact proctor.";
                    return;
                }
            }

            Directory.CreateDirectory(_sessionDataPath);

            _webViewEnvironment = await CoreWebView2Environment.CreateAsync(
                userDataFolder: _sessionDataPath
            );

            await BrowserView.EnsureCoreWebView2Async(_webViewEnvironment);

            ConfigureWebView2Settings();
            ConfigureSecurityHandlers();

            ShellLogger.Info(LogCategory.Navigation, $"Navigating to primary portal: {_config.PrimaryUrl}");
            BrowserView.CoreWebView2.Navigate(_config.PrimaryUrl);
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Lifecycle, $"Failed to initialize WebView2: {ex.Message}");
            StatusText.Text = $"Error initializing browser: {ex.Message}";
        }
    }

    private void ConfigureWebView2Settings()
    {
        var settings = BrowserView.CoreWebView2.Settings;

        settings.IsStatusBarEnabled = false;
        settings.IsZoomControlEnabled = false;
        settings.IsPinchZoomEnabled = false;
        settings.IsPasswordAutosaveEnabled = false;
        settings.IsGeneralAutofillEnabled = false;
        settings.AreDefaultContextMenusEnabled = false;
        settings.AreBrowserAcceleratorKeysEnabled = false;
        settings.AreDevToolsEnabled = false;
        settings.HiddenPdfToolbarItems = CoreWebView2PdfToolbarItems.Print | CoreWebView2PdfToolbarItems.Save | CoreWebView2PdfToolbarItems.SaveAs;
    }

    private void ConfigureSecurityHandlers()
    {
        var core = BrowserView.CoreWebView2;

        BrowserView.NavigationStarting += OnNavigationStarting;
        BrowserView.NavigationCompleted += OnNavigationCompleted;
        BrowserView.PreviewKeyDown += OnBrowserPreviewKeyDown;
        PreviewKeyDown += OnBrowserPreviewKeyDown;

        // Completely disallow right-click context menus
        core.ContextMenuRequested += (s, e) =>
        {
            e.Handled = true;
        };

        core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += OnWebResourceRequested;

        core.NewWindowRequested += OnNewWindowRequested;

        // M7 JS Submission Bridge
        core.WebMessageReceived += OnWebMessageReceived;
    }

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        var rawMessage = e.TryGetWebMessageAsString();
        ShellLogger.Info(LogCategory.Navigation, $"Received WebMessage from portal: {rawMessage}");

        if (string.Equals(rawMessage, "EXAM_SUBMITTED", StringComparison.OrdinalIgnoreCase))
        {
            TriggerExamSubmission();
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawMessage);
            if (doc.RootElement.TryGetProperty("action", out var actionElem) &&
                string.Equals(actionElem.GetString(), "EXAM_SUBMITTED", StringComparison.OrdinalIgnoreCase))
            {
                TriggerExamSubmission();
            }
        }
        catch
        {
            // Not a JSON message; ignore
        }
    }

    private void TriggerExamSubmission()
    {
        ShellLogger.Info(LogCategory.Lifecycle, "Exam submission confirmed via portal bridge.");
        Dispatcher.Invoke(() =>
        {
            SubmissionOverlay.Visibility = Visibility.Visible;
        });
    }

    private void OnFinishSessionClick(object sender, RoutedEventArgs e)
    {
        CleanUpAndExit();
    }

    private void OnNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs e)
    {
        ShellLogger.Info(LogCategory.Navigation, $"Navigation requested: {e.Uri}");

        if (!_domainMatcher.IsUriAllowed(e.Uri))
        {
            e.Cancel = true;
            ShellLogger.Warn(LogCategory.Navigation, $"Blocked navigation to unauthorized destination: {e.Uri}", new Dictionary<string, object>
            {
                ["Uri"] = e.Uri,
                ["SessionId"] = _sessionId
            });
            return;
        }
    }

    private void OnWebResourceRequested(object? sender, CoreWebView2WebResourceRequestedEventArgs e)
    {
        var uri = e.Request.Uri;

        if (!_domainMatcher.IsUriAllowed(uri))
        {
            ShellLogger.Warn(LogCategory.Navigation, $"Blocked subresource exfiltration attempt: {uri}");
            if (_webViewEnvironment != null)
            {
                e.Response = _webViewEnvironment.CreateWebResourceResponse(
                    Stream.Null,
                    403,
                    "Forbidden",
                    "Content-Type: text/plain"
                );
            }
        }
    }

    private void OnNewWindowRequested(object? sender, CoreWebView2NewWindowRequestedEventArgs e)
    {
        var targetUri = e.Uri;
        ShellLogger.Info(LogCategory.Navigation, $"Popup window requested for: {targetUri}");

        if (_domainMatcher.IsUriAllowed(targetUri))
        {
            var deferral = e.GetDeferral();
            if (_webViewEnvironment != null)
            {
                var popup = new OAuthPopupWindow(_webViewEnvironment, _domainMatcher, _config.PrimaryUrl, targetUri, e, deferral)
                {
                    Owner = this
                };
                popup.Show();
            }
            else
            {
                e.Handled = true;
                deferral.Complete();
            }
        }
        else
        {
            e.Handled = true;
            ShellLogger.Warn(LogCategory.Navigation, $"Blocked unauthorized popup request to: {targetUri}");
        }
    }

    private void OnBrowserPreviewKeyDown(object sender, KeyEventArgs e)
    {
        var hasCtrl = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
        var hasAlt = (Keyboard.Modifiers & ModifierKeys.Alt) != 0;
        var hasWin = (Keyboard.Modifiers & ModifierKeys.Windows) != 0;
        var hasShift = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;

        // 1. Intercept Escape key to prompt for Invigilator TOTP termination
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            PromptExamTermination();
            return;
        }

        // 2. Allow Ctrl + R for page refresh
        if (hasCtrl && !hasAlt && !hasWin && !hasShift && e.Key == Key.R)
        {
            ShellLogger.Info(LogCategory.Navigation, "User triggered manual refresh via Ctrl+R.");
            BrowserView.CoreWebView2?.Reload();
            e.Handled = true;
            return;
        }

        // 3. Developer exit hotkey (Ctrl + Shift + F12) allowed only in dev mode
        if (_isDevModeAllowed && hasCtrl && hasShift && !hasAlt && !hasWin && e.Key == Key.F12)
        {
            return;
        }

        // 4. Block all other Ctrl / Alt / Windows shortcuts and function keys
        if (hasCtrl || hasAlt || hasWin || (e.Key >= Key.F1 && e.Key <= Key.F12))
        {
            e.Handled = true;
            ShellLogger.Info(LogCategory.HookBlock, $"Blocked browser shortcut: {e.Key} (Modifiers: {Keyboard.Modifiers})");
        }
    }

    private void OnNavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        CaptureProtection.ApplyToWindowAndChildren(hwnd);

        if (e.IsSuccess)
        {
            ShellLogger.Info(LogCategory.Navigation, "Portal navigation loaded successfully.");
            LoadingOverlay.Visibility = Visibility.Collapsed;

            // Pattern check for submission completion URLs
            if (BrowserView.Source != null)
            {
                var currentUrl = BrowserView.Source.ToString().ToLowerInvariant();
                if (currentUrl.Contains("submitted") || currentUrl.Contains("submission-success") || currentUrl.Contains("exam-completed"))
                {
                    TriggerExamSubmission();
                }
            }
        }
        else
        {
            ShellLogger.Warn(LogCategory.Navigation, $"Portal navigation failed: {e.WebErrorStatus}");
            StatusText.Text = $"Portal load failed ({e.WebErrorStatus}). Please contact proctor.";
        }
    }

    private void OnWindowKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            PromptExamTermination();
            return;
        }

        // Dev escape hatch: Ctrl+Shift+F12
        if (_isDevModeAllowed && e.Key == Key.F12 &&
            (Keyboard.Modifiers & ModifierKeys.Control) != 0 &&
            (Keyboard.Modifiers & ModifierKeys.Shift) != 0)
        {
            var result = MessageBox.Show(
                "Exit ExamShell developer mode?",
                "ExamShell Dev Exit",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (result == MessageBoxResult.Yes)
            {
                CleanUpAndExit();
            }
        }
    }

    private void PromptExamTermination()
    {
        ShellLogger.Info(LogCategory.Lifecycle, "User pressed Escape. Presenting Invigilator Termination Dialog.");
        var dialog = new ExamTerminationDialog(_config.AdminTotpSecret, _isDevModeAllowed)
        {
            Owner = this
        };

        var result = dialog.ShowDialog();
        if (result == true)
        {
            ShellLogger.Info(LogCategory.Lifecycle, "Invigilator authorized exam termination via TOTP.");
            CleanUpAndExit();
        }
    }

    private void CleanUpAndExit()
    {
        ShellLogger.Info(LogCategory.Lifecycle, "ExamShell closing and releasing security monitors.");

        // 1. Release all OS-level hooks and Job Object (terminating child processes)
        _keyboardHook?.Dispose();
        _foregroundLock?.Dispose();
        _processWatcher?.Dispose();
        _jobObjectManager?.Dispose();

        // 2. Restore USB storage if blocked
        if (_config.BlockUsbStorage && !_isDevModeAllowed)
        {
            EnvironmentGuard.SetUsbStorageBlocked(false);
        }

        // 3. Wipe session profile
        if (_config.WipeProfileOnExit && Directory.Exists(_sessionDataPath))
        {
            try
            {
                BrowserView.Dispose();
                Directory.Delete(_sessionDataPath, true);
                ShellLogger.Info(LogCategory.Lifecycle, $"Wiped session profile at {_sessionDataPath}");
            }
            catch (Exception ex)
            {
                ShellLogger.Warn(LogCategory.Lifecycle, $"Could not wipe session data: {ex.Message}");
            }
        }

        Application.Current.Shutdown();
    }

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        CleanUpAndExit();
    }
}