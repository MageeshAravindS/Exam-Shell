using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class TimingDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "Timing & Hypervisor VM-Exit Latency";
    public DetectionCategory Category => DetectionCategory.TimingAnomalies;

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        if (!RuntimeInformation.ProcessArchitecture.Equals(Architecture.X64) &&
            !RuntimeInformation.ProcessArchitecture.Equals(Architecture.X86))
        {
            evidence.Add(new EvidenceItem(
                Name: "Instruction Timing Check",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: "Skipped timing anomaly probe on non-x86 architecture."
            ));
            return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
        }

        if (!X86Base.IsSupported)
        {
            return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
        }

        try
        {
            // Warm-up JIT
            for (int i = 0; i < 500; i++)
            {
                _ = X86Base.CpuId(0, 0);
            }

            const int iterations = 1000;
            var latencies = new long[iterations];

            for (int i = 0; i < iterations; i++)
            {
                long start = Stopwatch.GetTimestamp();
                _ = X86Base.CpuId(0, 0);
                long end = Stopwatch.GetTimestamp();
                latencies[i] = end - start;
            }

            // Convert to approximate nanoseconds
            double nanosecondsPerTick = (1_000_000_000.0) / Stopwatch.Frequency;
            Array.Sort(latencies);
            // Take median to filter out thread preemption spikes
            double medianLatencyNs = latencies[iterations / 2] * nanosecondsPerTick;
            double p90LatencyNs = latencies[(int)(iterations * 0.90)] * nanosecondsPerTick;

            // In typical bare-metal, CPUID median latency is < 150ns. In hypervisors requiring VM-Exit, it is often > 500ns - 2000ns.
            bool latencyAnomaly = medianLatencyNs > 650.0;

            evidence.Add(new EvidenceItem(
                Name: "CPUID VM-Exit Timing Overhead",
                Category: Category,
                Severity: latencyAnomaly ? EvidenceSeverity.Low : EvidenceSeverity.Info,
                Weight: latencyAnomaly ? 4 : 0,
                IsTriggered: latencyAnomaly,
                AssociatedVendor: latencyAnomaly ? HypervisorVendor.Unknown : HypervisorVendor.None,
                Details: latencyAnomaly
                    ? $"Instruction execution latency is elevated (Median: {medianLatencyNs:F1} ns, P90: {p90LatencyNs:F1} ns), consistent with hypervisor trap/VM-exit overhead."
                    : $"Instruction execution latency is standard (Median: {medianLatencyNs:F1} ns, P90: {p90LatencyNs:F1} ns).",
                RawValue: $"Median: {medianLatencyNs:F1}ns, P90: {p90LatencyNs:F1}ns"
            ));
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Timing Analysis Probe",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Timing check note: {ex.Message}"
            ));
        }

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }
}
