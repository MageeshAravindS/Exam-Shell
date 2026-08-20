using System.Diagnostics;
using System.Runtime.Versioning;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;
using VMDetector.Core;

namespace ExamShell.Watchdog;

[SupportedOSPlatform("windows")]
public static class SupervisorRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("==============================================================");
        Console.WriteLine("             ExamShell Preflight & Security Supervisor        ");
        Console.WriteLine("==============================================================");
        Console.ResetColor();

        bool isDevMode = args.Contains("--dev", StringComparer.OrdinalIgnoreCase);
        bool allowVm = args.Contains("--allow-vm", StringComparer.OrdinalIgnoreCase) ||
                       args.Contains("--skip-vm-check", StringComparer.OrdinalIgnoreCase);

        // 0. Ensure Microsoft Edge WebView2 runtime is present
        if (!WebView2Bootstrapper.IsWebView2Available())
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("\n[0/4] Microsoft Edge WebView2 runtime not found. Automatically downloading and installing...");
            Console.ResetColor();

            var installed = await WebView2Bootstrapper.EnsureWebView2InstalledAsync(msg => Console.WriteLine($"    {msg}"));
            if (!installed)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("❌ Failed to automatically install Microsoft Edge WebView2 runtime. Please install it manually.");
                Console.ResetColor();
                return 3;
            }
        }

        // 1. Preflight VM Detection Check
        if (!allowVm)
        {
            Console.WriteLine("\n[1/4] Running deep multi-layer VM and Hypervisor detection scan...");
            var (isAllowed, errorMsg, result) = await VmPreflightGuard.CheckAsync();

            if (!isAllowed)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("\n❌ PREFLIGHT CHECK FAILED: Virtual Machine Environment Detected!");
                Console.WriteLine($"   Confidence : {result.ConfidencePercentage:F1}%");
                Console.WriteLine($"   Hypervisor : {result.DominantVendor}");
                Console.WriteLine($"   Indicators : {result.TriggeredEvidence.Count()} indicator(s) triggered\n");
                Console.WriteLine("Security Policy: ExamShell cannot be executed inside virtual machines.");
                Console.WriteLine("Hint: To allow execution inside a virtual machine for testing, pass the --allow-vm argument.");
                Console.ResetColor();
                return 1;
            }

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[✔] Hardware Verified: Bare-metal execution environment confirmed (Confidence: {result.ConfidencePercentage:F1}%).");
            Console.ResetColor();
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[!] Notice: Virtual Machine execution permitted via --allow-vm argument.");
            Console.ResetColor();
        }

        // 2. Initialize Interception Driver for Ctrl+Alt+Del suppression
        Console.WriteLine("\n[2/4] Initializing Interception kernel filter driver (Ctrl+Alt+Del suppression)...");
        using var interceptionDriver = new InterceptionDriver();
        var driverActive = interceptionDriver.EnableFilter(blockCtrlAltDel: true, blockWindowsKey: true, blockAltTab: true);

        if (driverActive)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[✔] Interception filter active: Ctrl+Alt+Del (SAS) successfully blocked at driver level.");
            Console.ResetColor();
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[!] Warning: Interception driver not installed or unavailable. User-mode hooks will be used.");
            Console.ResetColor();
        }

        // 3. Terminate and suppress explorer.exe
        Console.WriteLine("\n[3/4] Locking desktop environment (force-closing explorer.exe)...");
        if (!isDevMode)
        {
            ExplorerGuard.KillExplorer();
        }
        else
        {
            Console.WriteLine("[INFO] Dev mode active: explorer.exe suppression optional.");
        }

        // 4. Locate and launch ExamShell.App binary directly
        Console.WriteLine("\n[4/4] Launching ExamShell main interface...");
        var appPath = ResolveAppExecutable();

        if (string.IsNullOrEmpty(appPath))
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("❌ Could not locate ExamShell.App.exe. Please build the solution first.");
            Console.ResetColor();
            Teardown(interceptionDriver);
            return 2;
        }

        Console.WriteLine($"[INFO] Target Shell Binary: {appPath}");

        var appArgs = new List<string>();
        if (isDevMode) appArgs.Add("--dev");
        if (allowVm) appArgs.Add("--allow-vm");

        var startInfo = new ProcessStartInfo
        {
            FileName = appPath,
            Arguments = string.Join(" ", appArgs),
            WorkingDirectory = Path.GetDirectoryName(appPath) ?? AppDomain.CurrentDomain.BaseDirectory,
            UseShellExecute = false
        };

        var shellProcess = Process.Start(startInfo);
        if (shellProcess == null)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("❌ Failed to start ExamShell.App process.");
            Console.ResetColor();
            Teardown(interceptionDriver);
            return 2;
        }

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"[✔] ExamShell active (PID: {shellProcess.Id}). Supervising session...");
        Console.ResetColor();

        // 5. Continuous Supervision Loop
        using var cts = new CancellationTokenSource();
        var suppressionTask = ExplorerGuard.StartSuppressionLoopAsync(() => !shellProcess.HasExited, cts.Token);

        try
        {
            await shellProcess.WaitForExitAsync(cts.Token);
            Console.WriteLine("\n[INFO] ExamShell process exited.");
        }
        catch (Exception ex)
        {
            ShellLogger.Warn(LogCategory.Watchdog, $"Supervision loop interrupted: {ex.Message}");
        }
        finally
        {
            cts.Cancel();
            await Task.WhenAny(suppressionTask, Task.Delay(1500));
            Teardown(interceptionDriver);
        }

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("==============================================================");
        Console.WriteLine("               Session Concluded Cleanly                      ");
        Console.WriteLine("==============================================================");
        Console.ResetColor();

        return 0;
    }

    private static string? ResolveAppExecutable()
    {
        var directCandidates = new[]
        {
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExamShell.App.exe"),
            Path.Combine(Directory.GetCurrentDirectory(), "ExamShell.App.exe"),
            Path.Combine(Directory.GetCurrentDirectory(), "src", "ExamShell.App", "bin", "Debug", "net8.0-windows", "ExamShell.App.exe"),
            Path.Combine(Directory.GetCurrentDirectory(), "dist", "app", "ExamShell.App.exe")
        };

        foreach (var path in directCandidates)
        {
            try
            {
                var full = Path.GetFullPath(path);
                if (File.Exists(full))
                {
                    return full;
                }
            }
            catch
            {
                // Ignore
            }
        }

        // Walk up from BaseDirectory
        var dir = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
        while (dir != null)
        {
            var testApp = Path.Combine(dir.FullName, "src", "ExamShell.App", "bin", "Debug", "net8.0-windows", "ExamShell.App.exe");
            if (File.Exists(testApp)) return Path.GetFullPath(testApp);

            testApp = Path.Combine(dir.FullName, "ExamShell.App", "bin", "Debug", "net8.0-windows", "ExamShell.App.exe");
            if (File.Exists(testApp)) return Path.GetFullPath(testApp);

            testApp = Path.Combine(dir.FullName, "ExamShell.App.exe");
            if (File.Exists(testApp)) return Path.GetFullPath(testApp);

            dir = dir.Parent;
        }

        return null;
    }

    private static void Teardown(InterceptionDriver driver)
    {
        Console.WriteLine("\n[CLEANUP] Disabling Interception driver and restoring keyboard...");
        driver.DisableFilter();

        Console.WriteLine("[CLEANUP] Ensuring Windows Explorer / Desktop is restored...");
        ExplorerGuard.RestartExplorer();
    }
}
