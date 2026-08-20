using System.Diagnostics;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;
using VMDetector.Core.Providers;
using VMDetector.Core.Scoring;

namespace VMDetector.Core;

public class VmDetectorEngine
{
    private readonly List<IVmDetectionProvider> _providers = new();

    public IReadOnlyList<IVmDetectionProvider> Providers => _providers.AsReadOnly();

    public VmDetectorEngine()
    {
        RegisterDefaultProviders();
    }

    public VmDetectorEngine(IEnumerable<IVmDetectionProvider> customProviders)
    {
        _providers.AddRange(customProviders);
    }

    private void RegisterDefaultProviders()
    {
        _providers.Add(new CpuIdDetectionProvider());
        _providers.Add(new SmbiosDetectionProvider());
        _providers.Add(new RegistryDetectionProvider());
        _providers.Add(new DeviceDriverDetectionProvider());
        _providers.Add(new NetworkDetectionProvider());
        _providers.Add(new FilesystemDetectionProvider());
        _providers.Add(new TimingDetectionProvider());
    }

    public void AddProvider(IVmDetectionProvider provider)
    {
        _providers.Add(provider);
    }

    public async Task<DetectionResult> ScanAsync(
        IProgress<(string ProviderName, int Completed, int Total)>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        var allEvidence = new List<EvidenceItem>();
        int total = _providers.Count;
        int completed = 0;

        foreach (var provider in _providers)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                var providerEvidence = await provider.RunCheckAsync(cancellationToken);
                allEvidence.AddRange(providerEvidence);
            }
            catch (Exception ex)
            {
                allEvidence.Add(new EvidenceItem(
                    Name: $"{provider.ProviderName} Error",
                    Category: provider.Category,
                    Severity: EvidenceSeverity.Low,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: $"Provider encountered an unhandled exception: {ex.Message}"
                ));
            }

            completed++;
            progress?.Report((provider.ProviderName, completed, total));
        }

        sw.Stop();
        return DetectionAggregator.Aggregate(allEvidence, sw.Elapsed);
    }
}
