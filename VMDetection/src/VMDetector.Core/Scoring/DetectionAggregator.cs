using VMDetector.Core.Models;

namespace VMDetector.Core.Scoring;

public static class DetectionAggregator
{
    private static readonly Dictionary<DetectionCategory, int> CategoryCaps = new()
    {
        { DetectionCategory.Cpu, 55 },
        { DetectionCategory.FirmwareSmbios, 40 },
        { DetectionCategory.Registry, 30 },
        { DetectionCategory.DevicesAndDrivers, 25 },
        { DetectionCategory.Network, 20 },
        { DetectionCategory.FilesystemAndProcesses, 25 },
        { DetectionCategory.TimingAnomalies, 5 }
    };

    public static DetectionResult Aggregate(IReadOnlyList<EvidenceItem> allEvidence, TimeSpan scanDuration)
    {
        var rawCategoryScores = new Dictionary<DetectionCategory, int>();
        foreach (DetectionCategory cat in Enum.GetValues<DetectionCategory>())
        {
            rawCategoryScores[cat] = 0;
        }

        var vendorScores = new Dictionary<HypervisorVendor, int>();
        foreach (HypervisorVendor vendor in Enum.GetValues<HypervisorVendor>())
        {
            vendorScores[vendor] = 0;
        }

        bool hasCriticalGuestCpuid = false;
        bool hasSmbiosVmHit = false;
        bool hasGuestProcess = false;
        bool hasGuestDisplayGpu = false;

        foreach (var item in allEvidence)
        {
            if (item.IsTriggered)
            {
                rawCategoryScores[item.Category] += item.Weight;

                if (item.AssociatedVendor != HypervisorVendor.None)
                {
                    vendorScores[item.AssociatedVendor] += item.Weight;
                }

                if (item.Category == DetectionCategory.Cpu && item.Severity == EvidenceSeverity.Critical)
                {
                    hasCriticalGuestCpuid = true;
                }

                if (item.Category == DetectionCategory.FirmwareSmbios && item.Severity == EvidenceSeverity.High)
                {
                    hasSmbiosVmHit = true;
                }

                if (item.Category == DetectionCategory.FilesystemAndProcesses && item.Name.StartsWith("Active Process", StringComparison.OrdinalIgnoreCase))
                {
                    hasGuestProcess = true;
                }

                if (item.Category == DetectionCategory.DevicesAndDrivers && item.Name.StartsWith("Display Adapter: Virtual GPU", StringComparison.OrdinalIgnoreCase))
                {
                    hasGuestDisplayGpu = true;
                }
            }
        }

        // Apply per-category caps
        var cappedCategoryScores = new Dictionary<DetectionCategory, int>();
        int totalCappedScore = 0;

        foreach (var (cat, rawScore) in rawCategoryScores)
        {
            int cap = CategoryCaps.TryGetValue(cat, out int maxCap) ? maxCap : 30;
            int cappedScore = Math.Min(rawScore, cap);
            cappedCategoryScores[cat] = cappedScore;
            totalCappedScore += cappedScore;
        }

        // Determine dominant vendor
        HypervisorVendor dominantVendor = HypervisorVendor.None;
        int maxVendorScore = 0;

        foreach (var kvp in vendorScores)
        {
            if (kvp.Key == HypervisorVendor.None) continue;

            if (kvp.Value > maxVendorScore ||
               (kvp.Value == maxVendorScore && dominantVendor == HypervisorVendor.Unknown && kvp.Key != HypervisorVendor.Unknown))
            {
                maxVendorScore = kvp.Value;
                dominantVendor = kvp.Key;
            }
        }

        if (totalCappedScore == 0)
        {
            dominantVendor = HypervisorVendor.None;
        }

        // Calculate confidence percentage
        // Primary corroborating proof: CPUID Guest leaf, SMBIOS VM vendor, Guest Process, or Virtual Display GPU
        bool hasPrimaryProof = hasCriticalGuestCpuid || hasSmbiosVmHit || hasGuestProcess || hasGuestDisplayGpu;

        double confidence;
        if (totalCappedScore == 0)
        {
            confidence = 0.0;
        }
        else if (hasCriticalGuestCpuid && (hasSmbiosVmHit || hasGuestProcess || hasGuestDisplayGpu))
        {
            // Fully corroborated VM
            confidence = 100.0;
        }
        else if (hasPrimaryProof)
        {
            // Strong single primary signal (e.g. CPUID Guest Leaf or VMware SMBIOS on bare metal or VM)
            double raw = 75.0 + ((totalCappedScore / 100.0) * 25.0);
            confidence = Math.Clamp(raw, 75.0, 100.0);
        }
        else
        {
            // Only secondary/weak signals without primary hypervisor proof (e.g. residual registry keys)
            double raw = (totalCappedScore / 50.0) * 40.0;
            confidence = Math.Clamp(raw, 0.0, 40.0);
        }

        confidence = Math.Round(confidence, 1);

        // Determine verdict
        DetectionVerdict verdict;
        if (confidence >= 70.0)
        {
            verdict = DetectionVerdict.VirtualMachine;
        }
        else if (confidence >= 35.0)
        {
            verdict = DetectionVerdict.SuspectedVirtualMachine;
        }
        else if (confidence > 0.0)
        {
            verdict = DetectionVerdict.LikelyBareMetal;
        }
        else
        {
            verdict = DetectionVerdict.BareMetal;
        }

        string summary = GenerateSummary(verdict, dominantVendor, confidence, allEvidence.Count(e => e.IsTriggered));

        return new DetectionResult
        {
            Verdict = verdict,
            ConfidencePercentage = confidence,
            DominantVendor = dominantVendor,
            SummaryText = summary,
            ScannedAt = DateTime.UtcNow,
            ScanDuration = scanDuration,
            Evidence = allEvidence,
            CategoryScores = cappedCategoryScores,
            VendorSignalScores = vendorScores
        };
    }

    private static string GenerateSummary(DetectionVerdict verdict, HypervisorVendor vendor, double confidence, int triggeredCount)
    {
        return verdict switch
        {
            DetectionVerdict.VirtualMachine =>
                $"Definitive virtual machine environment detected ({confidence}% confidence). Identified hypervisor: {vendor.ToFriendlyName()} with {triggeredCount} positive indicator(s).",

            DetectionVerdict.SuspectedVirtualMachine =>
                $"Suspicious indicators present ({confidence}% confidence). Possible virtual machine or containerized host with {triggeredCount} indicator(s).",

            DetectionVerdict.LikelyBareMetal =>
                $"System appears to be running on bare-metal hardware ({100.0 - confidence:F1}% bare-metal certainty) with {triggeredCount} minor indicator(s).",

            DetectionVerdict.BareMetal =>
                "Confirmed bare-metal physical hardware. No virtualization artifacts or guest hypervisor signatures detected.",

            _ => "Scan complete."
        };
    }
}
