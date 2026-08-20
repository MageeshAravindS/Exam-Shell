using System.Windows;
using VMDetector.Core.Models;

namespace VMDetector.Core;

public static class VmPreflightGuard
{
    /// <summary>
    /// Synchronously performs a deep multi-layer VM check and verifies bare-metal hardware.
    /// Returns true if running on bare metal; returns false if a VM is detected.
    /// </summary>
    public static bool EnsureBareMetal(out string? errorMessage)
    {
        var engine = new VmDetectorEngine();
        var result = Task.Run(() => engine.ScanAsync()).GetAwaiter().GetResult();

        if (result.Verdict == DetectionVerdict.VirtualMachine || result.ConfidencePercentage >= 70.0)
        {
            errorMessage = $"Virtual Machine Environment Detected ({result.ConfidencePercentage:F0}% confidence).\n\n" +
                           $"Detected Hypervisor: {result.DominantVendor.ToFriendlyName()}\n" +
                           $"Triggered Indicators: {result.TriggeredEvidence.Count()} indicator(s)\n\n" +
                           "This secure exam environment can only run on physical bare-metal hardware. " +
                           "Please close all virtual machines and restart the application on your physical computer.";
            return false;
        }

        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Asynchronously performs a deep multi-layer VM check.
    /// </summary>
    public static async Task<(bool IsAllowed, string? ErrorMessage, DetectionResult Result)> CheckAsync(CancellationToken cancellationToken = default)
    {
        var engine = new VmDetectorEngine();
        var result = await engine.ScanAsync(cancellationToken: cancellationToken);

        if (result.Verdict == DetectionVerdict.VirtualMachine || result.ConfidencePercentage >= 70.0)
        {
            string msg = $"Virtual Machine Environment Detected ({result.ConfidencePercentage:F0}% confidence).\n\n" +
                         $"Detected Hypervisor: {result.DominantVendor.ToFriendlyName()}\n" +
                         $"Triggered Indicators: {result.TriggeredEvidence.Count()} indicator(s)\n\n" +
                         "This secure exam environment can only run on physical bare-metal hardware. " +
                         "Please close all virtual machines and launch the application on your physical computer.";
            return (false, msg, result);
        }

        return (true, null, result);
    }
}
