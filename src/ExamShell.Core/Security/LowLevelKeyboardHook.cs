using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public sealed class LowLevelKeyboardHook : IDisposable
{
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_KEYUP = 0x0101;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const int WM_SYSKEYUP = 0x0105;

    private const int VK_TAB = 0x09;
    private const int VK_ESCAPE = 0x1B;
    private const int VK_SPACE = 0x20;
    private const int VK_F4 = 0x73;
    private const int VK_LWIN = 0x5B;
    private const int VK_RWIN = 0x5C;
    private const int VK_P = 0x50;
    private const int VK_SHIFT = 0x10;
    private const int VK_CONTROL = 0x11;

    private const int LLKHF_ALTDOWN = 0x20;

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    private readonly LowLevelKeyboardProc _proc;
    private IntPtr _hookId = IntPtr.Zero;
    private readonly bool _passiveLogOnly;

    public LowLevelKeyboardHook(bool passiveLogOnly = false)
    {
        _passiveLogOnly = passiveLogOnly;
        _proc = HookCallback;
    }

    public void Install()
    {
        if (_hookId == IntPtr.Zero)
        {
            using var curProcess = Process.GetCurrentProcess();
            using var curModule = curProcess.MainModule;
            var moduleHandle = GetModuleHandle(curModule?.ModuleName);
            _hookId = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, moduleHandle, 0);

            if (_hookId == IntPtr.Zero)
            {
                var errorCode = Marshal.GetLastWin32Error();
                ShellLogger.Error(LogCategory.HookBlock, $"Failed to install low-level keyboard hook. Error: {errorCode}");
            }
            else
            {
                ShellLogger.Info(LogCategory.HookBlock, $"Low-level keyboard hook installed (PassiveLogOnly={_passiveLogOnly}).");
            }
        }
    }

    public void Uninstall()
    {
        if (_hookId != IntPtr.Zero)
        {
            UnhookWindowsHookEx(_hookId);
            _hookId = IntPtr.Zero;
            ShellLogger.Info(LogCategory.HookBlock, "Low-level keyboard hook uninstalled.");
        }
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            var msg = wParam.ToInt32();
            if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN || msg == WM_KEYUP || msg == WM_SYSKEYUP)
            {
                var kbd = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
                var vkCode = (int)kbd.vkCode;
                var isAltDown = (kbd.flags & LLKHF_ALTDOWN) != 0;
                var isCtrlDown = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
                var isShiftDown = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;

                bool shouldBlock = false;
                string reason = string.Empty;

                // 1. Alt + Tab
                if (isAltDown && vkCode == VK_TAB)
                {
                    shouldBlock = true;
                    reason = "Alt+Tab";
                }
                // 2. Windows Keys (Left / Right)
                else if (vkCode == VK_LWIN || vkCode == VK_RWIN)
                {
                    shouldBlock = true;
                    reason = "Windows Key";
                }
                // 3. Alt + F4
                else if (isAltDown && vkCode == VK_F4)
                {
                    shouldBlock = true;
                    reason = "Alt+F4";
                }
                // 4. Alt + Esc
                else if (isAltDown && vkCode == VK_ESCAPE)
                {
                    shouldBlock = true;
                    reason = "Alt+Esc";
                }
                // 5. Alt + Space (System Menu)
                else if (isAltDown && vkCode == VK_SPACE)
                {
                    shouldBlock = true;
                    reason = "Alt+Space";
                }
                // 6. Ctrl + Esc (Start Menu)
                else if (isCtrlDown && vkCode == VK_ESCAPE)
                {
                    shouldBlock = true;
                    reason = "Ctrl+Esc";
                }
                // 7. Ctrl + Shift + Esc (Task Manager)
                else if (isCtrlDown && isShiftDown && vkCode == VK_ESCAPE)
                {
                    shouldBlock = true;
                    reason = "Ctrl+Shift+Esc";
                }
                // 8. Ctrl + P (Print)
                else if (isCtrlDown && vkCode == VK_P)
                {
                    shouldBlock = true;
                    reason = "Ctrl+P";
                }

                if (shouldBlock)
                {
                    ShellLogger.Info(LogCategory.HookBlock, $"Intercepted hotkey combination: {reason}");

                    if (!_passiveLogOnly)
                    {
                        // Return 1 to suppress the key message from propagating
                        return (IntPtr)1;
                    }
                }
            }
        }

        return CallNextHookEx(_hookId, nCode, wParam, lParam);
    }

    public void Dispose()
    {
        Uninstall();
    }
}
