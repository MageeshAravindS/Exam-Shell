namespace ExamShell.Core.Security;

public sealed class SingleInstanceGuard : IDisposable
{
    private readonly Mutex _mutex;
    private readonly bool _hasHandle;

    public bool IsSingleInstance => _hasHandle;

    public SingleInstanceGuard(string appIdentifier = "ExamShell_App_Instance_Mutex")
    {
        var mutexName = $"Global\\{appIdentifier}";
        try
        {
            _mutex = new Mutex(true, mutexName, out _hasHandle);
        }
        catch (UnauthorizedAccessException)
        {
            // Fallback for non-elevated user if Global\ is restricted
            _mutex = new Mutex(true, $"Local\\{appIdentifier}", out _hasHandle);
        }
    }

    public void Dispose()
    {
        if (_hasHandle)
        {
            try
            {
                _mutex.ReleaseMutex();
            }
            catch
            {
                // Mutex might already be closed
            }
        }
        _mutex.Dispose();
    }
}
