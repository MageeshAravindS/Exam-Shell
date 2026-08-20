using VMDetector.Core.Models;
using VMDetector.Core.Scoring;

namespace VMDetector.Tests;

public class ScoringTests
{
    [Fact]
    public void Aggregate_WhenNoEvidenceTriggered_ReturnsBareMetalWithZeroConfidence()
    {
        var evidence = new List<EvidenceItem>
        {
            new("CPUID.1:ECX[31]", DetectionCategory.Cpu, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Clear"),
            new("SMBIOS Vendor", DetectionCategory.FirmwareSmbios, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "ASUSTeK")
        };

        var result = DetectionAggregator.Aggregate(evidence, TimeSpan.FromMilliseconds(50));

        Assert.Equal(DetectionVerdict.BareMetal, result.Verdict);
        Assert.Equal(0.0, result.ConfidencePercentage);
        Assert.Equal(HypervisorVendor.None, result.DominantVendor);
        Assert.Empty(result.TriggeredEvidence);
    }

    [Fact]
    public void Aggregate_WhenBareMetalHostHasVbsAndVmwareInstalled_ReturnsBareMetal()
    {
        // On a bare-metal machine with VBS (Hyper-V Root Partition) and VMware Workstation (VMnet adapters / dormant inbox drivers):
        // All probes are marked IsTriggered = false (weight 0) by our refined providers.
        var evidence = new List<EvidenceItem>
        {
            new("CPUID.1:ECX[31] & Hyper-V Root Partition (VBS Host)", DetectionCategory.Cpu, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Host Root Partition"),
            new("CPUID.40000000h (Hyper-V Root Host Signature)", DetectionCategory.Cpu, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Microsoft Hv (Root)"),
            new("Host Virtual Switch: VMware Network Adapter VMnet1", DetectionCategory.Network, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Host Switch"),
            new("Host Virtual Switch: VMware Network Adapter VMnet8", DetectionCategory.Network, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Host Switch"),
            new("Host Hyper-V Infrastructure Driver", DetectionCategory.DevicesAndDrivers, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "ROOT\\VID\\0000"),
            new("Dormant Inbox Driver: vmbus", DetectionCategory.Registry, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Start=3"),
            new("Dormant Inbox Driver: hyperkbd", DetectionCategory.Registry, EvidenceSeverity.Info, 0, false, HypervisorVendor.None, "Start=3")
        };

        var result = DetectionAggregator.Aggregate(evidence, TimeSpan.FromMilliseconds(20));

        Assert.Equal(DetectionVerdict.BareMetal, result.Verdict);
        Assert.Equal(0.0, result.ConfidencePercentage);
        Assert.Equal(HypervisorVendor.None, result.DominantVendor);
        Assert.Empty(result.TriggeredEvidence);
    }

    [Fact]
    public void Aggregate_WhenCpuidBitAndLeafSignatureTriggered_ReturnsVirtualMachineWithHighConfidence()
    {
        var evidence = new List<EvidenceItem>
        {
            new("CPUID.1:ECX[31]", DetectionCategory.Cpu, EvidenceSeverity.High, 25, true, HypervisorVendor.Unknown, "Set"),
            new("CPUID.40000000h", DetectionCategory.Cpu, EvidenceSeverity.Critical, 30, true, HypervisorVendor.VMware, "VMwareVMware")
        };

        var result = DetectionAggregator.Aggregate(evidence, TimeSpan.FromMilliseconds(10));

        Assert.Equal(DetectionVerdict.VirtualMachine, result.Verdict);
        Assert.True(result.ConfidencePercentage >= 75.0);
        Assert.Equal(HypervisorVendor.VMware, result.DominantVendor);
        Assert.Equal(2, result.TriggeredEvidence.Count());
    }

    [Fact]
    public void Aggregate_WhenVirtualBoxEvidencePresent_DominantVendorIsVirtualBox()
    {
        var evidence = new List<EvidenceItem>
        {
            new("CPUID.1:ECX[31]", DetectionCategory.Cpu, EvidenceSeverity.High, 25, true, HypervisorVendor.Unknown, "Set"),
            new("CPUID.40000000h", DetectionCategory.Cpu, EvidenceSeverity.Critical, 30, true, HypervisorVendor.VirtualBox, "VBoxVBox"),
            new("SMBIOS System Product", DetectionCategory.FirmwareSmbios, EvidenceSeverity.High, 20, true, HypervisorVendor.VirtualBox, "VirtualBox"),
            new("Registry Key", DetectionCategory.Registry, EvidenceSeverity.Medium, 10, true, HypervisorVendor.VirtualBox, "VBoxGuest")
        };

        var result = DetectionAggregator.Aggregate(evidence, TimeSpan.FromMilliseconds(15));

        Assert.Equal(DetectionVerdict.VirtualMachine, result.Verdict);
        Assert.Equal(100.0, result.ConfidencePercentage);
        Assert.Equal(HypervisorVendor.VirtualBox, result.DominantVendor);
        Assert.Equal(60, result.VendorSignalScores[HypervisorVendor.VirtualBox]);
        Assert.Equal(25, result.VendorSignalScores[HypervisorVendor.Unknown]);
    }
}
