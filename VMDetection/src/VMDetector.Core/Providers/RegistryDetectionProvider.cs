using Microsoft.Win32;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class RegistryDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "Windows Registry Artifacts";
    public DetectionCategory Category => DetectionCategory.Registry;

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        // 1. BIOS & System Description Keys
        CheckHardwareDescription(evidence);

        // 2. Disk Enum Friendly Names
        CheckDiskEnum(evidence);

        // 3. VM-Specific Services and Drivers
        CheckServiceKeys(evidence);

        // 4. Guest Tools Software Keys
        CheckSoftwareKeys(evidence);

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }

    private void CheckHardwareDescription(List<EvidenceItem> evidence)
    {
        try
        {
            using var sysKey = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System");
            if (sysKey != null)
            {
                CheckRegistryValue(sysKey, "SystemBiosVersion", evidence, "System BIOS Version", 10);
                CheckRegistryValue(sysKey, "VideoBiosVersion", evidence, "Video BIOS Version", 10);
                CheckRegistryValue(sysKey, "Identifier", evidence, "System Identifier", 8);
            }

            using var biosKey = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            if (biosKey != null)
            {
                CheckRegistryValue(biosKey, "SystemManufacturer", evidence, "Registry System Manufacturer", 15);
                CheckRegistryValue(biosKey, "SystemProductName", evidence, "Registry System Product Name", 15);
                CheckRegistryValue(biosKey, "BaseBoardManufacturer", evidence, "Registry BaseBoard Manufacturer", 12);
                CheckRegistryValue(biosKey, "BaseBoardProduct", evidence, "Registry BaseBoard Product", 12);
                CheckRegistryValue(biosKey, "BIOSVendor", evidence, "Registry BIOS Vendor", 15);
                CheckRegistryValue(biosKey, "BIOSVersion", evidence, "Registry BIOS Version", 10);
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Hardware Description Registry Access",
                Category: Category,
                Severity: EvidenceSeverity.Low,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Could not inspect hardware registry: {ex.Message}"
            ));
        }
    }

    private void CheckRegistryValue(RegistryKey key, string valueName, List<EvidenceItem> evidence, string label, int weight)
    {
        object? valObj = key.GetValue(valueName);
        if (valObj == null) return;

        string combined;
        if (valObj is string[] strArr)
            combined = string.Join(", ", strArr);
        else
            combined = valObj.ToString() ?? "";

        if (string.IsNullOrWhiteSpace(combined)) return;

        var (vendor, matched) = SmbiosDetectionProvider.ClassifyFirmwareString(combined);
        if (matched)
        {
            evidence.Add(new EvidenceItem(
                Name: $"Registry: {label}",
                Category: Category,
                Severity: EvidenceSeverity.Medium,
                Weight: weight,
                IsTriggered: true,
                AssociatedVendor: vendor,
                Details: $"Registry key '{key.Name}\\{valueName}' indicates hypervisor artifact: \"{combined}\"",
                RawValue: combined
            ));
        }
    }

    private void CheckDiskEnum(List<EvidenceItem> evidence)
    {
        try
        {
            using var diskKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Disk\Enum");
            if (diskKey != null)
            {
                int count = Convert.ToInt32(diskKey.GetValue("Count") ?? 0);
                for (int i = 0; i < count; i++)
                {
                    string diskName = diskKey.GetValue(i.ToString())?.ToString() ?? "";
                    if (!string.IsNullOrEmpty(diskName))
                    {
                        var (vendor, matched) = CheckDiskDeviceName(diskName);
                        if (matched)
                        {
                            evidence.Add(new EvidenceItem(
                                Name: $"Registry: Disk Device Enum [{i}]",
                                Category: Category,
                                Severity: EvidenceSeverity.High,
                                Weight: 12,
                                IsTriggered: true,
                                AssociatedVendor: vendor,
                                Details: $"Disk device string is virtualized: \"{diskName}\" ({vendor.ToFriendlyName()})",
                                RawValue: diskName
                            ));
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore if key access fails
        }
    }

    public static (HypervisorVendor Vendor, bool Matched) CheckDiskDeviceName(string name)
    {
        string s = name.ToUpperInvariant();
        if (s.Contains("VMWARE")) return (HypervisorVendor.VMware, true);
        if (s.Contains("VBOX") || s.Contains("VIRTUALBOX")) return (HypervisorVendor.VirtualBox, true);
        if (s.Contains("QEMU") || s.Contains("VIRTIO")) return (HypervisorVendor.QemuKvm, true);
        if (s.Contains("MSFT VIRTUAL") || s.Contains("MICROSOFT VIRTUAL")) return (HypervisorVendor.HyperV, true);
        if (s.Contains("XEN")) return (HypervisorVendor.Xen, true);
        return (HypervisorVendor.None, false);
    }

    private void CheckServiceKeys(List<EvidenceItem> evidence)
    {
        // Notice: Inbox Windows drivers (vmbus, storvsc, netvsc, hyperkbd, HyperVideo, vid) are pre-shipped on all Windows installations.
        // Third-party guest integration services (VBoxGuest, vmhgfs, vmmouse, virtio, xenevtchn) are installed purely on guest VMs.
        var guestExclusiveServices = new[]
        {
            ("VBoxGuest", HypervisorVendor.VirtualBox, "VirtualBox Guest Integration Service", false),
            ("VBoxMouse", HypervisorVendor.VirtualBox, "VirtualBox Mouse Integration Driver", false),
            ("VBoxService", HypervisorVendor.VirtualBox, "VirtualBox Guest Additions Service", false),
            ("VBoxSF", HypervisorVendor.VirtualBox, "VirtualBox Shared Folders Driver", false),
            ("VBoxVideo", HypervisorVendor.VirtualBox, "VirtualBox Video Accelerator", false),
            ("vmhgfs", HypervisorVendor.VMware, "VMware Host-Guest Filesystem Driver", false),
            ("vmmouse", HypervisorVendor.VMware, "VMware Pointing Device Driver", false),
            ("vm3dmp", HypervisorVendor.VMware, "VMware SVGA 3D Miniport Driver", false),
            ("vmusbmouse", HypervisorVendor.VMware, "VMware USB Mouse Driver", false),
            ("virtio-win", HypervisorVendor.QemuKvm, "KVM VirtIO Windows Driver", false),
            ("viostor", HypervisorVendor.QemuKvm, "KVM VirtIO SCSI/Block Storage Driver", false),
            ("netkvm", HypervisorVendor.QemuKvm, "KVM VirtIO Network Driver", false),
            ("balloon", HypervisorVendor.QemuKvm, "KVM Memory Balloon Driver", false),
            ("xenevtchn", HypervisorVendor.Xen, "Xen Event Channel Driver", false),
            ("xennet", HypervisorVendor.Xen, "Xen Synthetic Network Driver", false),
            ("xenvbd", HypervisorVendor.Xen, "Xen Virtual Block Device Driver", false)
        };

        try
        {
            using var servicesRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesRoot != null)
            {
                foreach (var (svcName, vendor, description, _) in guestExclusiveServices)
                {
                    using var sub = servicesRoot.OpenSubKey(svcName);
                    if (sub != null)
                    {
                        evidence.Add(new EvidenceItem(
                            Name: $"Guest Service Key: {svcName}",
                            Category: Category,
                            Severity: EvidenceSeverity.Medium,
                            Weight: 10,
                            IsTriggered: true,
                            AssociatedVendor: vendor,
                            Details: $"Installed guest driver/service key found: '{svcName}' ({description})",
                            RawValue: sub.Name
                        ));
                    }
                }
            }
        }
        catch
        {
            // Ignore access errors
        }
    }

    private void CheckSoftwareKeys(List<EvidenceItem> evidence)
    {
        var softwareKeys = new[]
        {
            (@"SOFTWARE\Oracle\VirtualBox Guest Additions", HypervisorVendor.VirtualBox, "Oracle VirtualBox Guest Additions"),
            (@"SOFTWARE\VMware, Inc.\VMware Tools", HypervisorVendor.VMware, "VMware Tools"),
            (@"SOFTWARE\Microsoft\Virtual Machine\AutoInstallGuestOS", HypervisorVendor.HyperV, "Hyper-V Integration Components")
        };

        foreach (var (keyPath, vendor, name) in softwareKeys)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(keyPath);
                if (key != null)
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"Installed Software: {name}",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 15,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"Found guest management software registry configuration at 'HKLM\\{keyPath}'",
                        RawValue: key.Name
                    ));
                }
            }
            catch
            {
                // Continue
            }
        }
    }
}
