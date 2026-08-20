using System.Text.Json;
using System.Text.Json.Serialization;
using VMDetector.Core;
using VMDetector.Core.Models;

namespace VMDetector.Cli;

internal class Program
{
    private static async Task<int> Main(string[] args)
    {
        bool isJson = args.Any(a => a.Equals("--json", StringComparison.OrdinalIgnoreCase));
        bool isVerbose = args.Any(a => a.Equals("--verbose", StringComparison.OrdinalIgnoreCase) || a.Equals("-v", StringComparison.OrdinalIgnoreCase));
        bool isQuiet = args.Any(a => a.Equals("--quiet", StringComparison.OrdinalIgnoreCase) || a.Equals("-q", StringComparison.OrdinalIgnoreCase));
        bool isHelp = args.Any(a => a.Equals("--help", StringComparison.OrdinalIgnoreCase) || a.Equals("-h", StringComparison.OrdinalIgnoreCase) || a.Equals("/?"));

        if (isHelp)
        {
            PrintHelp();
            return 0;
        }

        try
        {
            var engine = new VmDetectorEngine();

            if (!isJson && !isQuiet)
            {
                PrintBanner();
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine("--> Executing multi-layer hypervisor & VM detection scan...");
                Console.ResetColor();
            }

            var result = await engine.ScanAsync();

            if (isJson)
            {
                var options = new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Converters = { new JsonStringEnumConverter() }
                };
                Console.WriteLine(JsonSerializer.Serialize(result, options));
                return GetExitCode(result.Verdict);
            }

            if (isQuiet)
            {
                return GetExitCode(result.Verdict);
            }

            PrintResult(result, isVerbose);
            return GetExitCode(result.Verdict);
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Error.WriteLine($"Fatal error executing VM detection: {ex.Message}");
            Console.ResetColor();
            return 2;
        }
    }

    private static void PrintBanner()
    {
        Console.ForegroundColor = ConsoleColor.Blue;
        Console.WriteLine(@"
╔════════════════════════════════════════════════════════════════════════════╗
║               WINDOWS VIRTUAL MACHINE & HYPERVISOR DETECTOR                ║
║                    Deep multi-layer hardware probe v1.0                    ║
╚════════════════════════════════════════════════════════════════════════════╝");
        Console.ResetColor();
    }

    private static void PrintHelp()
    {
        PrintBanner();
        Console.WriteLine(@"
USAGE:
    vmdetector [options]

OPTIONS:
    --json            Output complete detection results as structured JSON
    -v, --verbose     Show detailed diagnostic information including negative probes & raw values
    -q, --quiet       Suppress console output, exit code indicates verdict
    -h, --help        Show this help message

EXIT CODES:
    0                 Bare Metal hardware
    1                 Virtual Machine or Suspected VM detected
    2                 Scan execution error
");
    }

    private static void PrintResult(DetectionResult result, bool verbose)
    {
        Console.WriteLine();

        // Verdict banner
        var (verdictColor, verdictSymbol) = result.Verdict switch
        {
            DetectionVerdict.BareMetal => (ConsoleColor.Green, "[✔] BARE METAL HARDWARE"),
            DetectionVerdict.LikelyBareMetal => (ConsoleColor.DarkGreen, "[~] LIKELY BARE METAL"),
            DetectionVerdict.SuspectedVirtualMachine => (ConsoleColor.Yellow, "[⚠] SUSPECTED VIRTUAL MACHINE"),
            DetectionVerdict.VirtualMachine => (ConsoleColor.Red, "[✖] VIRTUAL MACHINE DETECTED"),
            _ => (ConsoleColor.White, "[?] UNKNOWN")
        };

        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("Verdict:            ");
        Console.ForegroundColor = verdictColor;
        Console.WriteLine(verdictSymbol);
        Console.ResetColor();

        Console.Write("Confidence:         ");
        PrintProgressBar(result.ConfidencePercentage);
        Console.WriteLine($" {result.ConfidencePercentage:F1}%");

        Console.Write("Identified Vendor:  ");
        Console.ForegroundColor = result.DominantVendor != HypervisorVendor.None ? ConsoleColor.Magenta : ConsoleColor.DarkGray;
        Console.WriteLine(result.DominantVendor.ToFriendlyName());
        Console.ResetColor();

        Console.Write("Scan Time:          ");
        Console.WriteLine($"{result.ScanDuration.TotalMilliseconds:F1} ms (Probed at {result.ScannedAt:u})");

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("------------------------- CATEGORY BREAKDOWN -------------------------");
        Console.ResetColor();

        foreach (var (cat, score) in result.CategoryScores)
        {
            string catName = cat.ToFriendlyName().PadRight(32);
            Console.Write($"  • {catName}: ");
            if (score > 0)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"+{score} pts");
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.DarkGreen;
                Console.WriteLine("Clean (0 pts)");
            }
            Console.ResetColor();
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("------------------------- TRIGGERED EVIDENCE -------------------------");
        Console.ResetColor();

        var triggered = result.TriggeredEvidence.ToList();
        if (triggered.Count == 0)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  No positive virtualization indicators triggered across any layer.");
            Console.ResetColor();
        }
        else
        {
            foreach (var item in triggered)
            {
                Console.ForegroundColor = item.Severity switch
                {
                    EvidenceSeverity.Critical => ConsoleColor.Red,
                    EvidenceSeverity.High => ConsoleColor.DarkRed,
                    EvidenceSeverity.Medium => ConsoleColor.Yellow,
                    _ => ConsoleColor.DarkYellow
                };
                Console.Write($"  [{item.Severity.ToString().ToUpperInvariant()}] ");
                Console.ForegroundColor = ConsoleColor.White;
                Console.Write($"{item.Name} ");
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine($"(+{item.Weight} pts | {item.AssociatedVendor.ToFriendlyName()})");
                Console.ResetColor();

                Console.WriteLine($"      Details: {item.Details}");
                if (!string.IsNullOrEmpty(item.RawValue) && verbose)
                {
                    Console.ForegroundColor = ConsoleColor.DarkCyan;
                    Console.WriteLine($"      Raw:     {item.RawValue}");
                    Console.ResetColor();
                }
            }
        }

        if (verbose)
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("-------------------- NEGATIVE / CLEAN PROBES (VERBOSE) ----------------");
            foreach (var item in result.Evidence.Where(e => !e.IsTriggered))
            {
                Console.WriteLine($"  [CLEAN] {item.Name} -> {item.Details}");
                if (!string.IsNullOrEmpty(item.RawValue))
                {
                    Console.WriteLine($"          Raw: {item.RawValue}");
                }
            }
            Console.ResetColor();
        }

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"Summary: {result.SummaryText}");
        Console.ResetColor();
    }

    private static void PrintProgressBar(double percentage)
    {
        int totalBlocks = 25;
        int filledBlocks = (int)Math.Round((percentage / 100.0) * totalBlocks);

        Console.ForegroundColor = percentage switch
        {
            >= 70.0 => ConsoleColor.Red,
            >= 35.0 => ConsoleColor.Yellow,
            _ => ConsoleColor.Green
        };

        Console.Write("[");
        Console.Write(new string('█', filledBlocks));
        Console.Write(new string('░', Math.Max(0, totalBlocks - filledBlocks)));
        Console.Write("]");
        Console.ResetColor();
    }

    private static int GetExitCode(DetectionVerdict verdict) => verdict switch
    {
        DetectionVerdict.BareMetal => 0,
        DetectionVerdict.LikelyBareMetal => 0,
        _ => 1
    };
}
