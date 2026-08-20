using System.Management;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class DeviceDriverDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "Devices, PnP & Display Drivers";
    public DetectionCategory Category => DetectionCategory.DevicesAndDrivers;

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        // 1. Video Display Controllers
        CheckVideoControllers(evidence);

        // 2. Virtual PnP Devices
        CheckPnpDevices(evidence);

        // 3. Sound / Multimedia controllers
        CheckSoundDevices(evidence);

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }

    private void CheckVideoControllers(List<EvidenceItem> evidence)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, VideoProcessor, DriverVersion, AdapterCompatibility FROM Win32_VideoController");
            foreach (ManagementObject mo in searcher.Get())
            {
                string name = mo["Name"]?.ToString() ?? "";
                string processor = mo["VideoProcessor"]?.ToString() ?? "";
                string combined = $"{name} {processor}".Trim();

                var (vendor, matched) = ClassifyDeviceString(combined);
                if (matched)
                {
                    evidence.Add(new EvidenceItem(
                        Name: "Display Adapter: Virtual GPU",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 18,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"Virtual display adapter detected: \"{name}\" ({vendor.ToFriendlyName()})",
                        RawValue: combined
                    ));
                }
                else if (!string.IsNullOrEmpty(name))
                {
                    evidence.Add(new EvidenceItem(
                        Name: "Display Adapter",
                        Category: Category,
                        Severity: EvidenceSeverity.Info,
                        Weight: 0,
                        IsTriggered: false,
                        AssociatedVendor: HypervisorVendor.None,
                        Details: $"Physical/Standard GPU: \"{name}\"",
                        RawValue: name
                    ));
                }
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Video Controller Query",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Video query note: {ex.Message}"
            ));
        }
    }

    private void CheckPnpDevices(List<EvidenceItem> evidence)
    {
        var knownPnpKeywords = new[]
        {
            ("VMware Pointing Device", HypervisorVendor.VMware),
            ("VMware Accelerated AMD PCNet", HypervisorVendor.VMware),
            ("VMware Virtual USB Video Mouse", HypervisorVendor.VMware),
            ("VMware VMCI Bus Device", HypervisorVendor.VMware),
            ("VirtualBox Guest Device", HypervisorVendor.VirtualBox),
            ("VirtualBox System Device", HypervisorVendor.VirtualBox),
            ("VirtualBox Device", HypervisorVendor.VirtualBox),
            ("Hyper-V Synthetic", HypervisorVendor.HyperV),
            ("Hyper-V Virtual Keyboard", HypervisorVendor.HyperV),
            ("Hyper-V Virtual Mouse", HypervisorVendor.HyperV),
            ("Hyper-V Virtual Video", HypervisorVendor.HyperV),
            ("Red Hat VirtIO", HypervisorVendor.QemuKvm),
            ("VirtIO Balloon", HypervisorVendor.QemuKvm),
            ("VirtIO Serial", HypervisorVendor.QemuKvm),
            ("Xen PV", HypervisorVendor.Xen),
            ("Parallels Virtual", HypervisorVendor.Parallels)
        };

        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, DeviceID, Manufacturer FROM Win32_PnPEntity WHERE Name IS NOT NULL");
            int matchesFound = 0;

            foreach (ManagementObject mo in searcher.Get())
            {
                string name = mo["Name"]?.ToString() ?? "";
                string devId = mo["DeviceID"]?.ToString() ?? "";

                // Explicitly exclude Host-side Hyper-V VID driver (ROOT\VID\0000)
                // This is a host-side virtualization driver loaded on any machine running VBS/WSL2/Hyper-V role.
                if (devId.StartsWith(@"ROOT\VID", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("Virtualization Infrastructure Driver", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Add(new EvidenceItem(
                        Name: "Host Hyper-V Infrastructure Driver",
                        Category: Category,
                        Severity: EvidenceSeverity.Info,
                        Weight: 0,
                        IsTriggered: false,
                        AssociatedVendor: HypervisorVendor.None,
                        Details: "Microsoft Hyper-V VID infrastructure driver is present on host (VBS/WSL2 enabled). Excluded from guest scoring.",
                        RawValue: devId
                    ));
                    continue;
                }

                // Check for VMBus synthetic device bus (only present inside Hyper-V guest VMs)
                if (devId.StartsWith(@"VMBUS\", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"Hyper-V VMBus Guest Device: {name}",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 15,
                        IsTriggered: true,
                        AssociatedVendor: HypervisorVendor.HyperV,
                        Details: $"Synthetic VMBus guest peripheral enumerated: \"{name}\" (ID: {devId})",
                        RawValue: devId
                    ));
                    continue;
                }

                foreach (var (kw, vendor) in knownPnpKeywords)
                {
                    if (name.Contains(kw, StringComparison.OrdinalIgnoreCase) || devId.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    {
                        matchesFound++;
                        if (matchesFound <= 5)
                        {
                            evidence.Add(new EvidenceItem(
                                Name: $"Virtual PnP Device: {name}",
                                Category: Category,
                                Severity: EvidenceSeverity.Medium,
                                Weight: 10,
                                IsTriggered: true,
                                AssociatedVendor: vendor,
                                Details: $"Identified virtual hardware entity: \"{name}\" (ID: {devId})",
                                RawValue: devId
                            ));
                        }
                        break;
                    }
                }
            }
        }
        catch
        {
            // Ignore WMI errors
        }
    }

    private void CheckSoundDevices(List<EvidenceItem> evidence)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, Manufacturer FROM Win32_SoundDevice");
            foreach (ManagementObject mo in searcher.Get())
            {
                string name = mo["Name"]?.ToString() ?? "";
                var (vendor, matched) = ClassifyDeviceString(name);
                if (matched)
                {
                    evidence.Add(new EvidenceItem(
                        Name: "Audio Controller: Virtual Sound Device",
                        Category: Category,
                        Severity: EvidenceSeverity.Medium,
                        Weight: 10,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"Virtual audio adapter identified: \"{name}\"",
                        RawValue: name
                    ));
                }
            }
        }
        catch
        {
            // Ignore
        }
    }

    public static (HypervisorVendor Vendor, bool Matched) ClassifyDeviceString(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return (HypervisorVendor.None, false);
        string upper = s.ToUpperInvariant();

        if (upper.Contains("VMWARE")) return (HypervisorVendor.VMware, true);
        if (upper.Contains("VIRTUALBOX") || upper.Contains("VBOX")) return (HypervisorVendor.VirtualBox, true);
        if (upper.Contains("HYPER-V") || upper.Contains("MICROSOFT HYPER-V")) return (HypervisorVendor.HyperV, true);
        if (upper.Contains("QEMU") || upper.Contains("VIRTIO") || upper.Contains("RED HAT") || upper.Contains("QXL") || upper.Contains("CIRRUS LOGIC")) return (HypervisorVendor.QemuKvm, true);
        if (upper.Contains("XEN")) return (HypervisorVendor.Xen, true);
        if (upper.Contains("PARALLELS")) return (HypervisorVendor.Parallels, true);

        return (HypervisorVendor.None, false);
    }
}
