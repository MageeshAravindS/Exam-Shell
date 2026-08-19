namespace ExamShell.Core.Security;

public interface IKeyboardFilterDriver : IDisposable
{
    /// <summary>
    /// Checks if the kernel-level keyboard filter driver is installed and accessible.
    /// </summary>
    bool IsDriverAvailable();

    /// <summary>
    /// Enables blocking of Ctrl+Alt+Del (Secure Attention Sequence / SAS) and other system-level hotkeys.
    /// </summary>
    bool EnableFilter(bool blockCtrlAltDel = true, bool blockWindowsKey = true, bool blockAltTab = true);

    /// <summary>
    /// Disables keyboard filter and restores normal input processing.
    /// </summary>
    bool DisableFilter();
}

/// <summary>
/// Default null-implementation / fallback when driver is not yet installed.
/// </summary>
public class NullKeyboardFilterDriver : IKeyboardFilterDriver
{
    public bool IsDriverAvailable() => false;
    public bool EnableFilter(bool blockCtrlAltDel = true, bool blockWindowsKey = true, bool blockAltTab = true) => false;
    public bool DisableFilter() => true;
    public void Dispose() { }
}
