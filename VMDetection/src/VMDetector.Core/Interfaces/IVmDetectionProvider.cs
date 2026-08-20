using VMDetector.Core.Models;

namespace VMDetector.Core.Interfaces;

public interface IVmDetectionProvider
{
    string ProviderName { get; }
    DetectionCategory Category { get; }
    Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default);
}
