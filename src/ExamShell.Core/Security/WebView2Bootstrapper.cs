using System.Diagnostics;
using System.Net.Http;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public static class WebView2Bootstrapper
{
    private const string EvergreenBootstrapperUrl = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

    /// <summary>
    /// Determines whether the Microsoft Edge WebView2 Runtime is installed and available.
    /// </summary>
    public static bool IsWebView2Available()
    {
        try
        {
            var version = CoreWebView2Environment.GetAvailableBrowserVersionString();
            return !string.IsNullOrWhiteSpace(version);
        }
        catch
        {
            // Check Registry fallback
            return CheckRegistryForWebView2();
        }
    }

    private static bool CheckRegistryForWebView2()
    {
        const string regKey64 = @"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-F500-4458-89F9-98A8F2445E1E}";
        const string regKey32 = @"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-F500-4458-89F9-98A8F2445E1E}";

        try
        {
            using var key64 = Registry.LocalMachine.OpenSubKey(regKey64);
            if (key64?.GetValue("pv") != null) return true;

            using var key32 = Registry.LocalMachine.OpenSubKey(regKey32);
            if (key32?.GetValue("pv") != null) return true;

            using var userKey = Registry.CurrentUser.OpenSubKey(regKey32);
            if (userKey?.GetValue("pv") != null) return true;
        }
        catch
        {
            // Ignore registry read errors
        }

        return false;
    }

    /// <summary>
    /// Downloads and silently installs the Microsoft Edge WebView2 Evergreen runtime if missing.
    /// </summary>
    public static async Task<bool> EnsureWebView2InstalledAsync(Action<string>? statusCallback = null)
    {
        if (IsWebView2Available())
        {
            ShellLogger.Info(LogCategory.Lifecycle, "Microsoft Edge WebView2 runtime is already present.");
            return true;
        }

        statusCallback?.Invoke("Microsoft Edge WebView2 runtime missing. Downloading bootstrapper...");
        ShellLogger.Warn(LogCategory.Lifecycle, "WebView2 runtime missing. Initiating automated Evergreen installation...");

        var tempDir = Path.GetTempPath();
        var bootstrapperPath = Path.Combine(tempDir, "MicrosoftEdgeWebview2Setup.exe");

        try
        {
            // 1. Download official bootstrapper from Microsoft
            using (var httpClient = new HttpClient { Timeout = TimeSpan.FromMinutes(2) })
            {
                var bytes = await httpClient.GetByteArrayAsync(EvergreenBootstrapperUrl);
                await File.WriteAllBytesAsync(bootstrapperPath, bytes);
            }

            statusCallback?.Invoke("Installing Microsoft Edge WebView2 Runtime silently...");
            ShellLogger.Info(LogCategory.Lifecycle, $"Downloaded WebView2 installer to {bootstrapperPath}. Executing /silent /install...");

            // 2. Run installer silently
            var psi = new ProcessStartInfo
            {
                FileName = bootstrapperPath,
                Arguments = "/silent /install",
                UseShellExecute = true,
                Verb = "runas" // Elevate if required for machine-wide install
            };

            var process = Process.Start(psi);
            if (process != null)
            {
                await process.WaitForExitAsync();
                ShellLogger.Info(LogCategory.Lifecycle, $"WebView2 setup process exited with code {process.ExitCode}");
            }

            // 3. Verify availability after install
            var isInstalled = IsWebView2Available();
            if (isInstalled)
            {
                statusCallback?.Invoke("Microsoft Edge WebView2 installed successfully.");
                ShellLogger.Info(LogCategory.Lifecycle, "WebView2 runtime installation verified successfully.");
            }
            else
            {
                statusCallback?.Invoke("Failed to verify WebView2 installation.");
                ShellLogger.Error(LogCategory.Lifecycle, "WebView2 runtime could not be verified after running bootstrapper.");
            }

            return isInstalled;
        }
        catch (Exception ex)
        {
            statusCallback?.Invoke($"Error installing WebView2: {ex.Message}");
            ShellLogger.Error(LogCategory.Lifecycle, $"WebView2 bootstrapper failed: {ex.Message}");
            return false;
        }
        finally
        {
            try
            {
                if (File.Exists(bootstrapperPath))
                {
                    File.Delete(bootstrapperPath);
                }
            }
            catch
            {
                // Ignore cleanup error
            }
        }
    }
}
