using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Text;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class CpuIdDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "CPUID Hypervisor Probes";
    public DetectionCategory Category => DetectionCategory.Cpu;

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        if (!RuntimeInformation.ProcessArchitecture.Equals(Architecture.X64) &&
            !RuntimeInformation.ProcessArchitecture.Equals(Architecture.X86))
        {
            evidence.Add(new EvidenceItem(
                Name: "CPUID Architecture Support",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Non-x86/x64 architecture ({RuntimeInformation.ProcessArchitecture}); CPUID hypervisor bit check skipped."
            ));
            return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
        }

        if (!X86Base.IsSupported)
        {
            evidence.Add(new EvidenceItem(
                Name: "CPUID Instruction Availability",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: "X86Base CPUID intrinsic is not supported on this platform."
            ));
            return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
        }

        try
        {
            // Probe 1: CPUID Leaf 1 (Feature Information) -> ECX bit 31
            var (eax1, ebx1, ecx1, edx1) = X86Base.CpuId(1, 0);
            bool hypervisorBit = (ecx1 & (1 << 31)) != 0;

            // Probe 2: CPUID Leaf 0x40000000 (Hypervisor Signature Leaf)
            var (eaxHv, ebxHv, ecxHv, edxHv) = X86Base.CpuId(unchecked((int)0x40000000), 0);
            string hvVendorString = DecodeString(ebxHv, ecxHv, edxHv);
            var (hvVendor, isKnownHv) = ParseHypervisorSignature(hvVendorString);

            // Crucial: Hyper-V Root Partition vs Guest Partition Disambiguation
            // In Microsoft Hyper-V (TLFS Section 2.4.4), Leaf 0x40000003 provides partition privileges in EBX & EDX.
            // Privileges such as AccessRootPaging (EBX bit 12: 0x1000) and CreatePartitions/AccessPartitionId (EBX bit 21: 0x200000 or EDX bit 0)
            // are ONLY granted to the Root/Host partition. A guest VM NEVER possesses root partition privileges.
            bool isHyperVRootPartition = false;
            if (hvVendor == HypervisorVendor.HyperV && (uint)eaxHv >= 0x40000003)
            {
                var (_, ebxFeat, _, edxFeat) = X86Base.CpuId(unchecked((int)0x40000003), 0);
                
                // Bit 12: AccessRootPaging (0x1000), Bit 21: AccessPartitionId/CreatePartitions (0x200000), EDX Bit 0: CreatePartitions
                if ((ebxFeat & 0x00201000) != 0 || (edxFeat & 0x01) != 0)
                {
                    isHyperVRootPartition = true;
                }
            }

            if (isHyperVRootPartition)
            {
                // This is a Host / Root partition (VBS / Core Isolation / WSL2 / Hyper-V host role active on Bare Metal)
                evidence.Add(new EvidenceItem(
                    Name: "CPUID.1:ECX[31] & Hyper-V Root Partition (VBS Host)",
                    Category: Category,
                    Severity: EvidenceSeverity.Info,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: "Hyper-V hypervisor is present in ROOT/HOST partition mode (AccessRootPaging & host partition privileges active). This confirms a Bare-Metal host with Virtualization-Based Security (VBS), Core Isolation, or WSL2 enabled, NOT a guest VM.",
                    RawValue: $"ECX=0x{ecx1:X8}, Leaf0x40000003.EBX=HostRoot"
                ));

                evidence.Add(new EvidenceItem(
                    Name: "CPUID.40000000h (Hyper-V Root Host Signature)",
                    Category: Category,
                    Severity: EvidenceSeverity.Info,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: $"Hypervisor vendor '{hvVendorString}' is running as the local Host Root partition on Bare Metal Hardware.",
                    RawValue: hvVendorString
                ));
            }
            else if (isKnownHv || (hypervisorBit && !string.IsNullOrWhiteSpace(hvVendorString) && hvVendorString.Any(char.IsLetterOrDigit)))
            {
                evidence.Add(new EvidenceItem(
                    Name: "CPUID.1:ECX[31] (Hypervisor Present Bit)",
                    Category: Category,
                    Severity: EvidenceSeverity.High,
                    Weight: 25,
                    IsTriggered: true,
                    AssociatedVendor: hvVendor,
                    Details: "Hypervisor Present bit is SET in CPUID feature leaf 1 (ECX bit 31) for a guest partition.",
                    RawValue: $"ECX=0x{ecx1:X8}"
                ));

                evidence.Add(new EvidenceItem(
                    Name: "CPUID.40000000h (Hypervisor Guest Signature)",
                    Category: Category,
                    Severity: EvidenceSeverity.Critical,
                    Weight: 30,
                    IsTriggered: true,
                    AssociatedVendor: hvVendor,
                    Details: $"Hypervisor guest vendor signature identified: '{hvVendorString}' ({hvVendor.ToFriendlyName()}). Max Leaf: 0x{eaxHv:X8}",
                    RawValue: hvVendorString
                ));
            }
            else
            {
                evidence.Add(new EvidenceItem(
                    Name: "CPUID.1:ECX[31] (Hypervisor Present Bit)",
                    Category: Category,
                    Severity: EvidenceSeverity.Info,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: "Hypervisor Present bit is CLEAR in CPUID feature leaf 1 (ECX bit 31).",
                    RawValue: $"ECX=0x{ecx1:X8}"
                ));

                evidence.Add(new EvidenceItem(
                    Name: "CPUID.40000000h (Hypervisor Vendor Signature)",
                    Category: Category,
                    Severity: EvidenceSeverity.Info,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: "No hypervisor signature detected at CPUID leaf 0x40000000.",
                    RawValue: hvVendorString
                ));
            }

            // Probe 3: CPU Brand String (CPUID Leaves 0x80000002 - 0x80000004)
            string brandString = GetCpuBrandString();
            var (brandVendor, brandDetected) = CheckCpuBrandString(brandString);

            evidence.Add(new EvidenceItem(
                Name: "CPUID Extended Leaves (Processor Brand String)",
                Category: Category,
                Severity: brandDetected ? EvidenceSeverity.High : EvidenceSeverity.Info,
                Weight: brandDetected ? 20 : 0,
                IsTriggered: brandDetected,
                AssociatedVendor: brandVendor,
                Details: brandDetected
                    ? $"Virtualized CPU brand string detected: '{brandString}' ({brandVendor.ToFriendlyName()})."
                    : $"Physical/Standard CPU brand string: '{brandString}'.",
                RawValue: brandString
            ));
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "CPUID Probe Execution",
                Category: Category,
                Severity: EvidenceSeverity.Low,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Error executing CPUID checks: {ex.Message}"
            ));
        }

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }

    private static string DecodeString(params int[] registers)
    {
        var bytes = new List<byte>(registers.Length * 4);
        foreach (var reg in registers)
        {
            bytes.AddRange(BitConverter.GetBytes(reg));
        }

        var result = Encoding.ASCII.GetString(bytes.ToArray()).TrimEnd('\0', ' ');
        return result;
    }

    public static (HypervisorVendor Vendor, bool IsKnown) ParseHypervisorSignature(string sig)
    {
        if (string.IsNullOrWhiteSpace(sig))
            return (HypervisorVendor.None, false);

        string cleaned = sig.Trim().TrimEnd('\0');

        if (cleaned.Contains("VMwareVMware", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.VMware, true);
        if (cleaned.Contains("Microsoft Hv", StringComparison.OrdinalIgnoreCase) || cleaned.Contains("MicrosoftHv", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.HyperV, true);
        if (cleaned.Contains("VBoxVBox", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.VirtualBox, true);
        if (cleaned.Contains("KVMKVMKVM", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.QemuKvm, true);
        if (cleaned.Contains("XenVMMXenVMM", StringComparison.OrdinalIgnoreCase) || cleaned.Contains("XenVMM", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.Xen, true);
        if (cleaned.Contains("prls hyperv", StringComparison.OrdinalIgnoreCase) || cleaned.Contains("Parallels", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.Parallels, true);
        if (cleaned.Contains("bhyve bhyve", StringComparison.OrdinalIgnoreCase) || cleaned.Contains("bhyve", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.Bhyve, true);
        if (cleaned.Contains("TCGTCGTCGTCG", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.QemuKvm, true);

        return (HypervisorVendor.Unknown, false);
    }

    private static string GetCpuBrandString()
    {
        try
        {
            var (maxExtEax, _, _, _) = X86Base.CpuId(unchecked((int)0x80000000), 0);
            if ((uint)maxExtEax < 0x80000004)
                return string.Empty;

            var b1 = X86Base.CpuId(unchecked((int)0x80000002), 0);
            var b2 = X86Base.CpuId(unchecked((int)0x80000003), 0);
            var b3 = X86Base.CpuId(unchecked((int)0x80000004), 0);

            var bytes = new List<byte>(48);
            foreach (var part in new[] { b1, b2, b3 })
            {
                bytes.AddRange(BitConverter.GetBytes(part.Eax));
                bytes.AddRange(BitConverter.GetBytes(part.Ebx));
                bytes.AddRange(BitConverter.GetBytes(part.Ecx));
                bytes.AddRange(BitConverter.GetBytes(part.Edx));
            }

            return Encoding.ASCII.GetString(bytes.ToArray()).TrimEnd('\0', ' ');
        }
        catch
        {
            return string.Empty;
        }
    }

    public static (HypervisorVendor Vendor, bool Detected) CheckCpuBrandString(string brand)
    {
        if (string.IsNullOrWhiteSpace(brand))
            return (HypervisorVendor.None, false);

        if (brand.Contains("QEMU Virtual CPU", StringComparison.OrdinalIgnoreCase) ||
            brand.Contains("Common KVM processor", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.QemuKvm, true);

        if (brand.Contains("Virtual CPU", StringComparison.OrdinalIgnoreCase) ||
            brand.Contains("VMware Virtual", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.VMware, true);

        if (brand.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase))
            return (HypervisorVendor.VirtualBox, true);

        return (HypervisorVendor.None, false);
    }
}
