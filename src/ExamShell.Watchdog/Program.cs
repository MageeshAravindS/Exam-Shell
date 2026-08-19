using System.Runtime.Versioning;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;
using ExamShell.Watchdog;

[assembly: SupportedOSPlatform("windows")]

// Handle command line flags for installation / manual registration
if (args.Length > 0)
{
    if (args[0].Equals("--register-shell", StringComparison.OrdinalIgnoreCase))
    {
        var appPath = args.Length > 1 ? args[1] : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExamShell.App.exe");
        Console.WriteLine($"Setting Winlogon shell to: {appPath}");
        var ok = ShellRegistryManager.SetCustomShell(appPath);
        Console.WriteLine(ok ? "Shell registration successful." : "Shell registration failed.");
        return;
    }
    if (args[0].Equals("--restore-shell", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("Restoring original Winlogon shell...");
        var ok = ShellRegistryManager.RestoreOriginalShell();
        Console.WriteLine(ok ? "Shell restored successfully." : "Shell restore failed.");
        return;
    }
    if (args[0].Equals("--check-shell", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine($"Current Winlogon shell: {ShellRegistryManager.GetCurrentShell()}");
        return;
    }
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "ExamShellWatchdog";
});
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
