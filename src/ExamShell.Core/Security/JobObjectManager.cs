using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;

namespace ExamShell.Core.Security;

[SupportedOSPlatform("windows")]
public sealed class JobObjectManager : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int JobObjectInformationClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryLimit;
        public UIntPtr PeakJobMemoryLimit;
    }

    private IntPtr _jobHandle = IntPtr.Zero;

    public JobObjectManager(string? jobName = null)
    {
        _jobHandle = CreateJobObject(IntPtr.Zero, jobName);
        if (_jobHandle != IntPtr.Zero)
        {
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            {
                BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                {
                    LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                }
            };

            var length = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            var extendedInfoPtr = Marshal.AllocHGlobal((int)length);
            try
            {
                Marshal.StructureToPtr(info, extendedInfoPtr, false);
                if (!SetInformationJobObject(_jobHandle, JobObjectExtendedLimitInformation, extendedInfoPtr, length))
                {
                    ShellLogger.Warn(LogCategory.Lifecycle, "Failed to set JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE on Job Object.");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(extendedInfoPtr);
            }
        }
    }

    /// <summary>
    /// Assigns a running process to the Job Object so it is killed when the shell process exits.
    /// </summary>
    public bool AssignProcess(Process process)
    {
        if (_jobHandle == IntPtr.Zero || process.HasExited)
        {
            return false;
        }

        try
        {
            var success = AssignProcessToJobObject(_jobHandle, process.Handle);
            if (success)
            {
                ShellLogger.Info(LogCategory.Lifecycle, $"Assigned PID {process.Id} ({process.ProcessName}) to Sandbox Job Object.");
            }
            else
            {
                var err = Marshal.GetLastWin32Error();
                ShellLogger.Warn(LogCategory.Lifecycle, $"Could not assign PID {process.Id} to Job Object (Error: {err})");
            }
            return success;
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Lifecycle, $"Exception assigning PID {process.Id} to Job Object: {ex.Message}");
            return false;
        }
    }

    public void Dispose()
    {
        if (_jobHandle != IntPtr.Zero)
        {
            CloseHandle(_jobHandle);
            _jobHandle = IntPtr.Zero;
            ShellLogger.Info(LogCategory.Lifecycle, "Job Object handle closed; child processes terminated.");
        }
    }
}
