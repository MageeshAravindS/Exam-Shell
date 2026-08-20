using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using ExamShell.Core.Security;

namespace ExamShell.App;

public partial class ExamTerminationDialog : Window
{
    private readonly string _totpSecret;
    private readonly bool _isDevMode;

    public ExamTerminationDialog(string totpSecret, bool isDevMode = false)
    {
        InitializeComponent();
        _totpSecret = string.IsNullOrWhiteSpace(totpSecret) ? "JBSWY3DPEHPK3PXP" : totpSecret;
        _isDevMode = isDevMode;
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        CaptureProtection.ApplyToWindowAndChildren(hwnd);
        OtpInputBox.Focus();
    }

    private void OnOtpInputKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            ValidateAndSubmit();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            DialogResult = false;
            Close();
            e.Handled = true;
        }
    }

    private void OnOtpTextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        ErrorMessageText.Visibility = Visibility.Collapsed;

        // Auto-validate when 6 digits are typed
        if (OtpInputBox.Text.Trim().Length == 6)
        {
            ValidateAndSubmit();
        }
    }

    private void OnAuthorizeClick(object sender, RoutedEventArgs e)
    {
        ValidateAndSubmit();
    }

    private void ValidateAndSubmit()
    {
        var inputOtp = OtpInputBox.Text.Trim();

        // 1. Verify against TOTP RFC 6238 (Google Authenticator) with +-30s window
        var isValidTotp = TotpAuthenticator.ValidateCode(_totpSecret, inputOtp);

        // 2. Dev mode bypass code (if enabled)
        if (!isValidTotp && _isDevMode && (inputOtp == "000000" || inputOtp == "123456"))
        {
            isValidTotp = true;
        }

        if (isValidTotp)
        {
            DialogResult = true;
            Close();
        }
        else
        {
            ErrorMessageText.Text = "Invalid or expired passcode. Please check Google Authenticator.";
            ErrorMessageText.Visibility = Visibility.Visible;
            OtpInputBox.SelectAll();
            OtpInputBox.Focus();
        }
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
