namespace VMDetector.Core.Models;

public record EvidenceItem(
    string Name,
    DetectionCategory Category,
    EvidenceSeverity Severity,
    int Weight,
    bool IsTriggered,
    HypervisorVendor AssociatedVendor,
    string Details,
    string? RawValue = null
);
