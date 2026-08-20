namespace VMDetector.Core.Models;

public enum DetectionVerdict
{
    BareMetal,
    LikelyBareMetal,
    SuspectedVirtualMachine,
    VirtualMachine
}

public static class DetectionVerdictExtensions
{
    public static string ToFriendlyName(this DetectionVerdict verdict) => verdict switch
    {
        DetectionVerdict.BareMetal => "Bare Metal Hardware",
        DetectionVerdict.LikelyBareMetal => "Likely Bare Metal Hardware",
        DetectionVerdict.SuspectedVirtualMachine => "Suspected Virtual Machine",
        DetectionVerdict.VirtualMachine => "Virtual Machine Detected",
        _ => verdict.ToString()
    };
}
