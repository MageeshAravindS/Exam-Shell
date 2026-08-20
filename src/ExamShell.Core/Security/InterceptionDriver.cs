using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public class InterceptionDriver : IKeyboardFilterDriver
{
    private const string DllName = "interception.dll";

    private const ushort INTERCEPTION_KEY_DOWN = 0x00;
    private const ushort INTERCEPTION_KEY_UP = 0x01;
    private const ushort INTERCEPTION_KEY_E0 = 0x02;
    private const ushort INTERCEPTION_KEY_E1 = 0x04;
    private const ushort INTERCEPTION_FILTER_KEY_ALL = 0xFFFF;

    private const ushort SCANCODE_CTRL = 0x1D;
    private const ushort SCANCODE_ALT = 0x38;
    private const ushort SCANCODE_DEL = 0x53;
    private const ushort SCANCODE_TAB = 0x0F;
    private const ushort SCANCODE_ESC = 0x01;
    private const ushort SCANCODE_WIN_L = 0x5B;
    private const ushort SCANCODE_WIN_R = 0x5C;

    [StructLayout(LayoutKind.Sequential)]
    private struct InterceptionKeyStroke
    {
        public ushort Code;
        public ushort State;
        public uint Information;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int InterceptionPredicate(int device);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr interception_create_context();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void interception_destroy_context(IntPtr context);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void interception_set_filter(IntPtr context, InterceptionPredicate predicate, ushort filter);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int interception_wait(IntPtr context);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int interception_wait_with_timeout(IntPtr context, ulong milliseconds);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int interception_receive(IntPtr context, int device, ref InterceptionKeyStroke stroke, uint nstroke);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int interception_send(IntPtr context, int device, ref InterceptionKeyStroke stroke, uint nstroke);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int interception_is_keyboard(int device);

    private IntPtr _context = IntPtr.Zero;
    private Thread? _workerThread;
    private volatile bool _isRunning = false;
    private bool _blockCad = true;
    private bool _blockWinKey = true;
    private bool _blockAltTab = true;

    // Track modifier states
    private bool _lCtrlDown = false;
    private bool _rCtrlDown = false;
    private bool _lAltDown = false;
    private bool _rAltDown = false;

    public bool IsDriverAvailable()
    {
        try
        {
            var ctx = interception_create_context();
            if (ctx != IntPtr.Zero)
            {
                interception_destroy_context(ctx);
                return true;
            }
            return false;
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Lifecycle, $"Interception driver check failed: {ex.Message}");
            return false;
        }
    }

    public bool EnableFilter(bool blockCtrlAltDel = true, bool blockWindowsKey = true, bool blockAltTab = true)
    {
        if (_isRunning)
        {
            return true;
        }

        _blockCad = blockCtrlAltDel;
        _blockWinKey = blockWindowsKey;
        _blockAltTab = blockAltTab;

        try
        {
            _context = interception_create_context();
            if (_context == IntPtr.Zero)
            {
                ShellLogger.Warn(LogCategory.Lifecycle, "Could not create Interception context (driver not installed or failed).");
                return false;
            }

            interception_set_filter(_context, interception_is_keyboard, INTERCEPTION_FILTER_KEY_ALL);

            _isRunning = true;
            _workerThread = new Thread(WorkerLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Highest,
                Name = "InterceptionDriverWorker"
            };
            _workerThread.Start();

            ShellLogger.Info(LogCategory.Lifecycle, "Interception keyboard filter driver active. Ctrl+Alt+Del suppression engaged.");
            return true;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Lifecycle, $"Error enabling Interception driver filter: {ex.Message}");
            return false;
        }
    }

    private void WorkerLoop()
    {
        var stroke = new InterceptionKeyStroke();

        while (_isRunning && _context != IntPtr.Zero)
        {
            try
            {
                var device = interception_wait_with_timeout(_context, 500);
                if (device == 0 || !_isRunning)
                {
                    continue;
                }

                if (interception_receive(_context, device, ref stroke, 1) <= 0)
                {
                    continue;
                }

                bool isE0 = (stroke.State & INTERCEPTION_KEY_E0) != 0;
                bool isUp = (stroke.State & INTERCEPTION_KEY_UP) != 0;

                // Update Control key state
                if (stroke.Code == SCANCODE_CTRL)
                {
                    if (isE0) _rCtrlDown = !isUp;
                    else _lCtrlDown = !isUp;
                }

                // Update Alt key state
                if (stroke.Code == SCANCODE_ALT)
                {
                    if (isE0) _rAltDown = !isUp;
                    else _lAltDown = !isUp;
                }

                bool ctrlPressed = _lCtrlDown || _rCtrlDown;
                bool altPressed = _lAltDown || _rAltDown;

                // 1. Drop Ctrl + Alt + Delete (SAS)
                if (_blockCad && stroke.Code == SCANCODE_DEL && ctrlPressed && altPressed)
                {
                    ShellLogger.Security("[DRIVER LEVEL] Intercepted and DROPPED Ctrl+Alt+Del (SAS) keystroke.", new Dictionary<string, object>
                    {
                        ["Code"] = stroke.Code,
                        ["State"] = stroke.State,
                        ["Mechanism"] = "InterceptionKernelDriver"
                    });
                    // Omit interception_send -> Hardware/Winlogon will never receive the SAS
                    continue;
                }

                // 2. Drop Windows keys
                if (_blockWinKey && (stroke.Code == SCANCODE_WIN_L || stroke.Code == SCANCODE_WIN_R))
                {
                    ShellLogger.Info(LogCategory.HookBlock, "[DRIVER LEVEL] Intercepted and DROPPED Windows Key.");
                    continue;
                }

                // 3. Drop Alt + Tab
                if (_blockAltTab && stroke.Code == SCANCODE_TAB && altPressed)
                {
                    ShellLogger.Info(LogCategory.HookBlock, "[DRIVER LEVEL] Intercepted and DROPPED Alt+Tab.");
                    continue;
                }

                // Forward all permitted keystrokes to Windows
                interception_send(_context, device, ref stroke, 1);
            }
            catch (Exception ex)
            {
                ShellLogger.Warn(LogCategory.Lifecycle, $"Interception worker error: {ex.Message}");
            }
        }
    }

    public bool DisableFilter()
    {
        if (!_isRunning && _context == IntPtr.Zero)
        {
            return true;
        }

        _isRunning = false;

        try
        {
            if (_context != IntPtr.Zero)
            {
                interception_destroy_context(_context);
                _context = IntPtr.Zero;
            }

            _workerThread?.Join(1000);
            _workerThread = null;

            ShellLogger.Info(LogCategory.Lifecycle, "Interception keyboard filter driver disabled; normal keyboard operation restored.");
            return true;
        }
        catch (Exception ex)
        {
            ShellLogger.Error(LogCategory.Lifecycle, $"Error disabling Interception filter: {ex.Message}");
            return false;
        }
    }

    public void Dispose()
    {
        DisableFilter();
    }
}
