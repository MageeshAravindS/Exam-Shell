using System.Runtime.Versioning;
using System.Text;
using ExamShell.Core.Config;
using ExamShell.Core.Logging;
using ExamShell.Core.Security;

[assembly: SupportedOSPlatform("windows")]

namespace ExamShell.Cli;

[SupportedOSPlatform("windows")]
public class Program
{
    private static readonly byte[] DevKey = Encoding.UTF8.GetBytes("ExamShell_Default_Dev_Key_2026!");

    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 0;
        }

        var command = args[0].ToLowerInvariant();
        return command switch
        {
            "config" => HandleConfigCommand(args.Skip(1).ToArray()),
            "profile" => HandleProfileCommand(args.Skip(1).ToArray()),
            "status" => HandleStatusCommand(),
            "logs" => HandleLogsCommand(args.Skip(1).ToArray()),
            "--help" or "-h" or "help" => PrintUsage(),
            _ => HandleUnknown(args[0])
        };
    }

    private static int PrintUsage()
    {
        Console.WriteLine("========================================");
        Console.WriteLine("           ExamShell CLI Tool           ");
        Console.WriteLine("========================================");
        Console.WriteLine("Usage:");
        Console.WriteLine("  examshell config init [--out <path>]");
        Console.WriteLine("  examshell config verify [--in <path>]");
        Console.WriteLine("  examshell config sign [--in <path>] [--out <path>]");
        Console.WriteLine("  examshell config set --allowed-url <url>");
        Console.WriteLine("  examshell config set --debug-mode <true|false>");
        Console.WriteLine("  examshell config add-app --name <name> --path <path> [--hash <sha256>]");
        Console.WriteLine("  examshell profile export --out <path> [--sign]");
        Console.WriteLine("  examshell profile apply --in <path> [--verify-signature]");
        Console.WriteLine("  examshell status");
        Console.WriteLine("  examshell logs tail [--lines <n>]");
        Console.WriteLine("  examshell logs export --out <path>");
        Console.WriteLine();
        return 0;
    }

    private static int HandleConfigCommand(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine("Subcommands for config: init, verify, sign, set, add-app");
            return 1;
        }

        var sub = args[0].ToLowerInvariant();
        var inPath = GetArgValue(args, "--in") ?? "ExamShellConfig.json";

        if (sub == "init")
        {
            var outPath = GetArgValue(args, "--out") ?? "ExamShellConfig.json";
            var config = ExamShellConfig.CreateDefault();
            ConfigService.SaveAndSign(config, outPath, DevKey);
            Console.WriteLine($"Initialized default signed config at: {Path.GetFullPath(outPath)}");
            Console.WriteLine($"Signature: {config.Signature}");
            return 0;
        }

        if (sub == "verify")
        {
            var (success, config, error) = ConfigService.LoadAndVerify(inPath, DevKey);
            if (success && config != null)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"[VALID] Config at '{inPath}' is authentic and valid.");
                Console.ResetColor();
                Console.WriteLine($"Target Portal        : {config.PrimaryUrl}");
                Console.WriteLine($"Allowed Auth Domains : {string.Join(", ", config.AllowedAuthDomains)}");
                Console.WriteLine($"Debug Mode           : {config.DebugMode}");
                Console.WriteLine($"Whitelisted Apps     : {config.DebugAllowedApps.Count}");
                return 0;
            }

            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[INVALID] Config verification failed: {error}");
            Console.ResetColor();
            return 1;
        }

        if (sub == "sign")
        {
            if (!File.Exists(inPath))
            {
                Console.WriteLine($"Error: file not found '{inPath}'");
                return 1;
            }

            var json = File.ReadAllText(inPath);
            var config = ConfigService.Deserialize(json);
            if (config == null)
            {
                Console.WriteLine("Error: Invalid JSON.");
                return 1;
            }

            var outPath = GetArgValue(args, "--out") ?? inPath;
            ConfigService.SaveAndSign(config, outPath, DevKey);
            Console.WriteLine($"Signed and saved config to: {Path.GetFullPath(outPath)}");
            Console.WriteLine($"New Signature: {config.Signature}");
            return 0;
        }

        if (sub == "set")
        {
            var allowedUrl = GetArgValue(args, "--allowed-url");
            var debugModeStr = GetArgValue(args, "--debug-mode");
            var blockedProcess = GetArgValue(args, "--blocked-process");
            var captureMode = GetArgValue(args, "--capture-mode");

            var config = File.Exists(inPath)
                ? ConfigService.Deserialize(File.ReadAllText(inPath)) ?? ExamShellConfig.CreateDefault()
                : ExamShellConfig.CreateDefault();

            if (!string.IsNullOrWhiteSpace(allowedUrl))
            {
                config.PrimaryUrl = allowedUrl;
                Console.WriteLine($"Updated PrimaryUrl to: {allowedUrl}");
            }

            if (!string.IsNullOrWhiteSpace(debugModeStr) && bool.TryParse(debugModeStr, out var dm))
            {
                config.DebugMode = dm;
                Console.WriteLine($"Updated DebugMode to: {dm}");
            }

            if (!string.IsNullOrWhiteSpace(captureMode))
            {
                config.CaptureProtection.Mode = captureMode;
                Console.WriteLine($"Updated CaptureProtection Mode to: {captureMode}");
            }

            if (!string.IsNullOrWhiteSpace(blockedProcess))
            {
                if (!config.CaptureProtection.BlockedProcessNames.Contains(blockedProcess, StringComparer.OrdinalIgnoreCase))
                {
                    config.CaptureProtection.BlockedProcessNames.Add(blockedProcess);
                }
                Console.WriteLine($"Added '{blockedProcess}' to BlockedProcessNames list.");
            }

            var outPath = GetArgValue(args, "--out") ?? inPath;
            ConfigService.SaveAndSign(config, outPath, DevKey);
            Console.WriteLine($"Saved and re-signed configuration to: {Path.GetFullPath(outPath)}");
            return 0;
        }

        if (sub == "add-app")
        {
            var name = GetArgValue(args, "--name");
            var path = GetArgValue(args, "--path");
            var hash = GetArgValue(args, "--hash");

            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(path))
            {
                Console.WriteLine("Error: --name and --path are required.");
                return 1;
            }

            var config = File.Exists(inPath)
                ? ConfigService.Deserialize(File.ReadAllText(inPath)) ?? ExamShellConfig.CreateDefault()
                : ExamShellConfig.CreateDefault();

            // Auto-compute hash if file exists and hash wasn't provided
            if (string.IsNullOrWhiteSpace(hash) && File.Exists(path))
            {
                hash = ConfigService.ComputeFileSha256(path);
                Console.WriteLine($"Auto-computed binary SHA-256: {hash}");
            }

            config.DebugAllowedApps.RemoveAll(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            config.DebugAllowedApps.Add(new DebugAppEntry
            {
                Name = name,
                Path = path,
                Sha256 = hash ?? string.Empty
            });

            var outPath = GetArgValue(args, "--out") ?? inPath;
            ConfigService.SaveAndSign(config, outPath, DevKey);
            Console.WriteLine($"Added app '{name}' and re-signed configuration at: {Path.GetFullPath(outPath)}");
            return 0;
        }

        Console.WriteLine($"Unknown config action: {sub}");
        return 1;
    }

    private static int HandleProfileCommand(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine("Subcommands for profile: export, apply");
            return 1;
        }

        var sub = args[0].ToLowerInvariant();
        if (sub == "export")
        {
            var outPath = GetArgValue(args, "--out") ?? "ExamProfile.json";
            var inPath = GetArgValue(args, "--in") ?? "ExamShellConfig.json";
            var shouldSign = args.Contains("--sign", StringComparer.OrdinalIgnoreCase);

            var config = File.Exists(inPath)
                ? ConfigService.Deserialize(File.ReadAllText(inPath)) ?? ExamShellConfig.CreateDefault()
                : ExamShellConfig.CreateDefault();

            if (shouldSign)
            {
                ConfigService.SaveAndSign(config, outPath, DevKey);
            }
            else
            {
                File.WriteAllText(outPath, ConfigService.Serialize(config));
            }

            Console.WriteLine($"Exported exam profile to: {Path.GetFullPath(outPath)} (Signed={shouldSign})");
            return 0;
        }

        if (sub == "apply")
        {
            var inPath = GetArgValue(args, "--in");
            if (string.IsNullOrWhiteSpace(inPath) || !File.Exists(inPath))
            {
                Console.WriteLine("Error: Please provide a valid file via --in <path>");
                return 1;
            }

            var verifySig = args.Contains("--verify-signature", StringComparer.OrdinalIgnoreCase);
            if (verifySig)
            {
                var (success, _, error) = ConfigService.LoadAndVerify(inPath, DevKey);
                if (!success)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine($"Signature verification failed: {error}");
                    Console.ResetColor();
                    return 1;
                }
            }

            var targetPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExamShellConfig.json");
            File.Copy(inPath, targetPath, true);
            Console.WriteLine($"Successfully applied profile from '{inPath}' to active shell configuration.");
            return 0;
        }

        Console.WriteLine($"Unknown profile command: {sub}");
        return 1;
    }

    private static int HandleStatusCommand()
    {
        Console.WriteLine("ExamShell System Status:");
        Console.WriteLine($"----------------------------------------");
        Console.WriteLine($"Current Winlogon Shell : {ShellRegistryManager.GetCurrentShell()}");
        Console.WriteLine($"Log Storage Directory  : {ShellLogger.LogDirectory}");
        Console.WriteLine($"Log Active File        : {ShellLogger.LogFilePath}");
        return 0;
    }

    private static int HandleLogsCommand(string[] args)
    {
        if (args.Length == 0 || args[0].Equals("tail", StringComparison.OrdinalIgnoreCase))
        {
            var lineCount = 20;
            var customLines = GetArgValue(args, "--lines");
            if (customLines != null && int.TryParse(customLines, out var parsed))
            {
                lineCount = parsed;
            }

            if (!File.Exists(ShellLogger.LogFilePath))
            {
                Console.WriteLine($"No log file found at {ShellLogger.LogFilePath}");
                return 0;
            }

            var lines = File.ReadAllLines(ShellLogger.LogFilePath);
            var tail = lines.TakeLast(lineCount);
            foreach (var line in tail)
            {
                Console.WriteLine(line);
            }
            return 0;
        }

        if (args[0].Equals("export", StringComparison.OrdinalIgnoreCase))
        {
            var outPath = GetArgValue(args, "--out");
            if (string.IsNullOrWhiteSpace(outPath))
            {
                Console.WriteLine("Please provide --out <path>");
                return 1;
            }

            if (File.Exists(ShellLogger.LogFilePath))
            {
                File.Copy(ShellLogger.LogFilePath, outPath, true);
                Console.WriteLine($"Exported logs to: {Path.GetFullPath(outPath)}");
                return 0;
            }

            Console.WriteLine("No logs to export.");
            return 1;
        }

        return 0;
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1];
            }
        }
        return null;
    }

    private static int HandleUnknown(string cmd)
    {
        Console.WriteLine($"Unknown command: {cmd}. Run 'examshell help' for usage.");
        return 1;
    }
}
