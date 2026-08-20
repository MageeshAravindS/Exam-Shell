using System.Net.NetworkInformation;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class NetworkDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "Network Adapters & MAC OUI Vendor";
    public DetectionCategory Category => DetectionCategory.Network;

    private static readonly Dictionary<string, (HypervisorVendor Vendor, string VendorName)> KnownMacOuiPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        // VMware
        { "000569", (HypervisorVendor.VMware, "VMware, Inc.") },
        { "000C29", (HypervisorVendor.VMware, "VMware, Inc.") },
        { "001C14", (HypervisorVendor.VMware, "VMware, Inc.") },
        { "005056", (HypervisorVendor.VMware, "VMware, Inc.") },

        // Oracle VirtualBox
        { "080027", (HypervisorVendor.VirtualBox, "PCS Systemtechnik GmbH / Oracle VirtualBox") },
        { "0A0027", (HypervisorVendor.VirtualBox, "Oracle VirtualBox") },

        // Microsoft Hyper-V / Virtual PC
        { "00155D", (HypervisorVendor.HyperV, "Microsoft Corporation (Hyper-V)") },
        { "0003FF", (HypervisorVendor.HyperV, "Microsoft Corporation (Virtual PC)") },

        // Xen
        { "00163E", (HypervisorVendor.Xen, "Xensource, Inc. / Xen Project") },

        // QEMU / KVM
        { "525400", (HypervisorVendor.QemuKvm, "QEMU / KVM Virtual NIC") },
        { "525401", (HypervisorVendor.QemuKvm, "QEMU / KVM Virtual NIC") },

        // Parallels
        { "001C42", (HypervisorVendor.Parallels, "Parallels, Inc.") }
    };

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (var nic in interfaces)
            {
                // Skip loopback or tunnel adapters
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                    continue;

                string macAddress = nic.GetPhysicalAddress().ToString();
                if (string.IsNullOrEmpty(macAddress) || macAddress.Length < 6)
                    continue;

                string formattedMac = FormatMacAddress(macAddress);
                string ouiPrefix = macAddress.Substring(0, 6).ToUpperInvariant();

                // Check if this is a HOST-SIDE virtual switch (e.g. VMware Workstation VMnet1/VMnet8, Hyper-V Default Switch, VirtualBox Host-Only)
                // These exist on a BARE METAL host machine when virtualization tools are installed to host VMs, and do NOT indicate the machine is a guest.
                bool isHostVirtualSwitch = IsHostSideVirtualSwitch(nic.Name, nic.Description);

                if (isHostVirtualSwitch)
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"Host Virtual Switch: {nic.Name}",
                        Category: Category,
                        Severity: EvidenceSeverity.Info,
                        Weight: 0,
                        IsTriggered: false,
                        AssociatedVendor: HypervisorVendor.None,
                        Details: $"Network adapter '{nic.Name}' is a host-side virtual switch/bridge ({nic.Description}). Excluded from guest scoring.",
                        RawValue: formattedMac
                    ));
                    continue;
                }

                if (KnownMacOuiPrefixes.TryGetValue(ouiPrefix, out var matchInfo))
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"MAC OUI Match: {nic.Name}",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 10,
                        IsTriggered: true,
                        AssociatedVendor: matchInfo.Vendor,
                        Details: $"Adapter '{nic.Name}' MAC ({formattedMac}) matches known hypervisor OUI block: {matchInfo.VendorName}",
                        RawValue: formattedMac
                    ));
                }
                else
                {
                    // Check adapter description for guest synthetic NICs (excluding host virtual switches)
                    var (descVendor, descMatched) = SmbiosDetectionProvider.ClassifyFirmwareString(nic.Description);
                    if (descMatched)
                    {
                        evidence.Add(new EvidenceItem(
                            Name: $"Network Adapter Description: {nic.Name}",
                            Category: Category,
                            Severity: EvidenceSeverity.Medium,
                            Weight: 8,
                            IsTriggered: true,
                            AssociatedVendor: descVendor,
                            Details: $"Guest network adapter description indicates hypervisor: '{nic.Description}'",
                            RawValue: nic.Description
                        ));
                    }
                }
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Network Inspection",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Network adapter enumeration note: {ex.Message}"
            ));
        }

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }

    public static bool IsHostSideVirtualSwitch(string name, string description)
    {
        string combined = $"{name} {description}".ToUpperInvariant();

        // VMware Host Virtual Switches (VMware Workstation / Player host networking)
        if (combined.Contains("VMNET") || combined.Contains("VMWARE NETWORK ADAPTER"))
            return true;

        // VirtualBox Host-Only Network
        if (combined.Contains("VIRTUALBOX HOST-ONLY") || combined.Contains("HOST-ONLY ETHERNET ADAPTER"))
            return true;

        // Hyper-V Host Virtual Switches (vEthernet on host OS)
        if (combined.Contains("VETHERNET") || combined.Contains("DEFAULT SWITCH") || combined.Contains("WSL") || combined.Contains("HYPER-V VIRTUAL ETHERNET ADAPTER"))
            return true;

        return false;
    }

    public static string FormatMacAddress(string mac)
    {
        if (mac.Length != 12) return mac;
        return string.Join(":", Enumerable.Range(0, 6).Select(i => mac.Substring(i * 2, 2)));
    }

    public static (HypervisorVendor Vendor, string Description, bool Matched) MatchMacOui(string mac)
    {
        string cleaned = new string(mac.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();
        if (cleaned.Length < 6) return (HypervisorVendor.None, string.Empty, false);

        string prefix = cleaned.Substring(0, 6);
        if (KnownMacOuiPrefixes.TryGetValue(prefix, out var info))
        {
            return (info.Vendor, info.VendorName, true);
        }

        return (HypervisorVendor.None, string.Empty, false);
    }
}
