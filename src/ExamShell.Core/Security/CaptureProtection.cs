using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Interop;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public static class CaptureProtection
{
    private const int WM_DISPLAYCHANGE = 0x007E;

    public const uint WDA_NONE = 0x00;
    public const uint WDA_MONITOR = 0x01;
    public const uint WDA_EXCLUDEFROMCAPTURE = 0x11; // Windows 10 Version 2004+

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint pdwAffinity);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumChildWindows(IntPtr hwndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    /// <summary>
    /// Applies display affinity hardware exclusion to the specified window handle.
    /// Prevents screen recording, screen sharing, and capture APIs from reading the window contents.
    /// </summary>
    public static bool Apply(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            // First attempt modern Windows 10 2004+ WDA_EXCLUDEFROMCAPTURE (0x11)
            var ok = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
            if (ok)
            {
                ShellLogger.Info(LogCategory.CaptureProtection, $"Display affinity set to WDA_EXCLUDEFROMCAPTURE (0x11) for HWND: 0x{hwnd:X}");
                return true;
            }

            var err = Marshal.GetLastWin32Error();
            ShellLogger.Warn(LogCategory.CaptureProtection, $"SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed (Win32 Error: {err}). Falling back to WDA_MONITOR...");

            // Fallback to legacy WDA_MONITOR (0x01)
            ok = SetWindowDisplayAffinity(hwnd, WDA_MONITOR);
            if (ok)
            {
                ShellLogger.Info(LogCategory.CaptureProtection, $"Display affinity set to legacy WDA_MONITOR (0x01) for HWND: 0x{hwnd:X}");
                return true;
            }

            err = Marshal.GetLastWin32Error();
            ShellLogger.Error(LogCategory.CaptureProtection, $"SetWindowDisplayAffinity failed completely for HWND 0x{hwnd:X} (Win32 Error: {err})");
            return false;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.CaptureProtection, $"Exception applying display affinity: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Recursively applies display affinity to the root window and all its child HWNDs (e.g. WebView2 render hosts).
    /// </summary>
    public static void ApplyToWindowAndChildren(IntPtr rootHwnd)
    {
        if (rootHwnd == IntPtr.Zero)
        {
            return;
        }

        Apply(rootHwnd);

        try
        {
            EnumChildWindows(rootHwnd, (childHwnd, _) =>
            {
                Apply(childHwnd);
                return true;
            }, IntPtr.Zero);
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.CaptureProtection, $"Error enumerating child HWNDs for affinity: {ex.Message}");
        }
    }

    /// <summary>
    /// Verifies that hardware capture protection is actively applied to the specified window.
    /// </summary>
    public static bool Verify(IntPtr hwnd, out uint affinity)
    {
        affinity = WDA_NONE;
        if (hwnd == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            if (GetWindowDisplayAffinity(hwnd, out affinity))
            {
                var isProtected = (affinity == WDA_EXCLUDEFROMCAPTURE || affinity == WDA_MONITOR);
                ShellLogger.Info(LogCategory.CaptureProtection, $"Verified display affinity for HWND 0x{hwnd:X}: 0x{affinity:X} (Protected={isProtected})");
                return isProtected;
            }

            var err = Marshal.GetLastWin32Error();
            ShellLogger.Warn(LogCategory.CaptureProtection, $"GetWindowDisplayAffinity failed for HWND 0x{hwnd:X} (Win32 Error: {err})");
            return false;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.CaptureProtection, $"Exception verifying display affinity: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Attaches an HwndSourceHook to the window to automatically re-apply display affinity
    /// whenever a WM_DISPLAYCHANGE message is received (e.g. monitor topology or DWM reset).
    /// </summary>
    public static void AttachDisplayChangeHook(Window window)
    {
        var helper = new WindowInteropHelper(window);
        var hwnd = helper.Handle;
        if (hwnd == IntPtr.Zero)
        {
            return;
        }

        var source = HwndSource.FromHwnd(hwnd);
        source?.AddHook((IntPtr hwndMsg, int msg, IntPtr wParam, IntPtr lParam, ref bool handled) =>
        {
            if (msg == WM_DISPLAYCHANGE)
            {
                ShellLogger.Info(LogCategory.CaptureProtection, $"WM_DISPLAYCHANGE received on HWND 0x{hwndMsg:X}. Re-applying display affinity to hierarchy...");
                ApplyToWindowAndChildren(hwndMsg);
            }
            return IntPtr.Zero;
        });
    }
}
