using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public sealed class ForegroundWindowLock : IDisposable
{
    private const uint EVENT_SYSTEM_FOREGROUND = 0x0003;
    private const uint WINEVENT_OUTOFCONTEXT = 0;

    private delegate void WinEventDelegate(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime);

    [DllImport("user32.dll")]
    private static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr hmodWinEventProc, WinEventDelegate lpfnWinEventProc, uint idProcess, uint idThread, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern bool UnhookWinEvent(IntPtr hWinEventHook);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr hWnd);

    private const int SW_SHOWMAXIMIZED = 3;

    private readonly IntPtr _targetHwnd;
    private readonly uint _targetProcessId;
    private readonly WinEventDelegate _delegate;
    private IntPtr _hook = IntPtr.Zero;
    private readonly bool _isActive;

    public ForegroundWindowLock(IntPtr targetHwnd, bool isActive = true)
    {
        _targetHwnd = targetHwnd;
        _isActive = isActive;
        _targetProcessId = (uint)Process.GetCurrentProcess().Id;
        _delegate = WinEventProc;
    }

    public void Start()
    {
        if (_hook == IntPtr.Zero && _isActive)
        {
            _hook = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, IntPtr.Zero, _delegate, 0, 0, WINEVENT_OUTOFCONTEXT);
            ShellLogger.Info(LogCategory.FocusEnforcement, $"Foreground window lock hook started for HWND 0x{_targetHwnd.ToInt64():X}.");
        }
    }

    public void Stop()
    {
        if (_hook != IntPtr.Zero)
        {
            UnhookWinEvent(_hook);
            _hook = IntPtr.Zero;
            ShellLogger.Info(LogCategory.FocusEnforcement, "Foreground window lock hook stopped.");
        }
    }

    private void WinEventProc(IntPtr hWinEventHook, uint eventType, IntPtr hwnd, int idObject, int idChild, uint dwEventThread, uint dwmsEventTime)
    {
        if (hwnd == IntPtr.Zero || hwnd == _targetHwnd)
        {
            return;
        }

        GetWindowThreadProcessId(hwnd, out var activePid);
        if (activePid != _targetProcessId && activePid != 0)
        {
            ShellLogger.Warn(LogCategory.FocusEnforcement, $"External window gained focus (HWND: 0x{hwnd.ToInt64():X}, PID: {activePid}). Reclaiming focus.");

            BringWindowToTop(_targetHwnd);
            SetForegroundWindow(_targetHwnd);
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
