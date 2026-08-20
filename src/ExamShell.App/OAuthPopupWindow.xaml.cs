using System.Windows;
using Microsoft.Web.WebView2.Core;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;

namespace ExamShell.App;

public partial class OAuthPopupWindow : Window
{
    private readonly CoreWebView2Environment _environment;
    private readonly DomainMatcher _domainMatcher;
    private readonly string _primaryHost;
    private readonly string _targetUri;
    private readonly CoreWebView2NewWindowRequestedEventArgs? _args;
    private readonly CoreWebView2Deferral? _deferral;

    public OAuthPopupWindow(
        CoreWebView2Environment env,
        DomainMatcher domainMatcher,
        string primaryUrl,
        string targetUri,
        CoreWebView2NewWindowRequestedEventArgs? args = null,
        CoreWebView2Deferral? deferral = null)
    {
        InitializeComponent();
        _environment = env;
        _domainMatcher = domainMatcher;
        _targetUri = targetUri;
        _args = args;
        _deferral = deferral;

        if (Uri.TryCreate(primaryUrl, UriKind.Absolute, out var uri))
        {
            _primaryHost = uri.Host;
        }
        else
        {
            _primaryHost = "ps.bitsathy.ac.in";
        }

        SourceInitialized += (s, e) =>
        {
            var hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
            if (hwnd != IntPtr.Zero)
            {
                CaptureProtection.Apply(hwnd);
                CaptureProtection.AttachDisplayChangeHook(this);
            }
        };
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await PopupBrowserView.EnsureCoreWebView2Async(_environment);

            var settings = PopupBrowserView.CoreWebView2.Settings;
            settings.AreDevToolsEnabled = false;
            settings.AreDefaultContextMenusEnabled = false;
            settings.AreBrowserAcceleratorKeysEnabled = false;
            settings.IsStatusBarEnabled = false;
            settings.IsZoomControlEnabled = false;
            settings.IsPasswordAutosaveEnabled = false;
            settings.IsGeneralAutofillEnabled = false;

            PopupBrowserView.NavigationStarting += OnPopupNavigationStarting;
            PopupBrowserView.NavigationCompleted += OnPopupNavigationCompleted;
            PopupBrowserView.CoreWebView2.ContextMenuRequested += (s, args) => args.Handled = true;
            PopupBrowserView.CoreWebView2.WindowCloseRequested += (s, args) => Close();

            if (_args != null && _deferral != null)
            {
                _args.NewWindow = PopupBrowserView.CoreWebView2;
                _args.Handled = true;
                _deferral.Complete();
            }
            else if (!string.IsNullOrEmpty(_targetUri))
            {
                PopupBrowserView.CoreWebView2.Navigate(_targetUri);
            }
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Navigation, $"Error initializing OAuth popup: {ex.Message}");
            _deferral?.Complete();
            Close();
        }
    }

    private void OnPopupNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs e)
    {
        ShellLogger.Info(LogCategory.Navigation, $"[OAuth Popup] Navigation to: {e.Uri}");

        if (!_domainMatcher.IsUriAllowed(e.Uri))
        {
            ShellLogger.Warn(LogCategory.Navigation, $"[OAuth Popup] Blocked navigation to unauthorized domain: {e.Uri}");
            e.Cancel = true;
            return;
        }

        // If redirected back to the primary exam domain, auth is complete -> close popup
        if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var uri) &&
            uri.Host.Equals(_primaryHost, StringComparison.OrdinalIgnoreCase) &&
            !uri.AbsolutePath.Contains("login", StringComparison.OrdinalIgnoreCase))
        {
            ShellLogger.Info(LogCategory.Navigation, $"[OAuth Popup] Auth complete; closing popup.");
            Close();
        }
    }

    private void OnPopupNavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs e)
    {
        PopupLoadingOverlay.Visibility = Visibility.Collapsed;
    }

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        try
        {
            _deferral?.Complete();
        }
        catch
        {
            // Ignore if already completed
        }
    }
}
