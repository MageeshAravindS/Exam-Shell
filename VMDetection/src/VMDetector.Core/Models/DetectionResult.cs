namespace VMDetector.Core.Models;

public class DetectionResult
{
    public DetectionVerdict Verdict { get; init; }
    public double ConfidencePercentage { get; init; } // 0.0 to 100.0%
    public HypervisorVendor DominantVendor { get; init; }
    public string SummaryText { get; init; } = string.Empty;
    public DateTime ScannedAt { get; init; } = DateTime.UtcNow;
    public TimeSpan ScanDuration { get; init; }
    public IReadOnlyList<EvidenceItem> Evidence { get; init; } = Array.Empty<EvidenceItem>();
    public Dictionary<DetectionCategory, int> CategoryScores { get; init; } = new();
    public Dictionary<HypervisorVendor, int> VendorSignalScores { get; init; } = new();

    public IEnumerable<EvidenceItem> TriggeredEvidence => Evidence.Where(e => e.IsTriggered);
}
