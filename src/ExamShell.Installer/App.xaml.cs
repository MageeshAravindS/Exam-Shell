using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows;

namespace ExamShell.Installer;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        var args = e.Args;
        var exePath = Environment.ProcessPath ?? Assembly.GetExecutingAssembly().Location;
        var exeName = Path.GetFileName(exePath).ToLowerInvariant();

        var isUninstall = args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase) ||
                                        a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase) ||
                                        a.Equals("-u", StringComparison.OrdinalIgnoreCase)) ||
                          exeName.Contains("uninstall");

        var isWorker = args.Any(a => a.Equals("--worker", StringComparison.OrdinalIgnoreCase));

        var programFilesDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ExamShell");
        var isInProgramFiles = exePath.StartsWith(programFilesDir, StringComparison.OrdinalIgnoreCase);

        // If launched from inside C:\Program Files\ExamShell to uninstall, we must spawn from %TEMP%
        // to prevent file-locking our own executable and installation directory
        if (isUninstall && isInProgramFiles && !isWorker)
        {
            try
            {
                var tempDir = Path.Combine(Path.GetTempPath(), "ExamShell-Uninstall");
                Directory.CreateDirectory(tempDir);
                var tempExe = Path.Combine(tempDir, "Uninstall-ExamShell.exe");

                File.Copy(exePath, tempExe, true);

                Process.Start(new ProcessStartInfo
                {
                    FileName = tempExe,
                    Arguments = "--uninstall --worker",
                    WorkingDirectory = tempDir,
                    UseShellExecute = true
                });

                Shutdown(0);
                return;
            }
            catch
            {
                // Fallback to normal execution if temp copy fails
            }
        }

        base.OnStartup(e);
    }
}
