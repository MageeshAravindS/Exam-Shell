using System.Diagnostics;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class FilesystemDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "Guest Tools, Filesystem & Running Processes";
    public DetectionCategory Category => DetectionCategory.FilesystemAndProcesses;

    private static readonly (string Path, HypervisorVendor Vendor, string Description)[] KnownDirectories =
    {
        (@"C:\Program Files\VMware\VMware Tools", HypervisorVendor.VMware, "VMware Tools Directory"),
        (@"C:\Program Files (x86)\VMware\VMware Tools", HypervisorVendor.VMware, "VMware Tools (x86) Directory"),
        (@"C:\Program Files\Oracle\VirtualBox Guest Additions", HypervisorVendor.VirtualBox, "Oracle VirtualBox Guest Additions Directory"),
        (@"C:\Program Files\Qemu-ga", HypervisorVendor.QemuKvm, "QEMU Guest Agent Directory"),
        (@"C:\Program Files (x86)\XenPV", HypervisorVendor.Xen, "Citrix / Xen Guest Tools Directory"),
        (@"C:\Program Files\Parallels\Parallels Tools", HypervisorVendor.Parallels, "Parallels Tools Directory")
    };

    // Guest-exclusive drivers (excluding host-shared drivers like vmci.sys or inbox vmbus.sys)
    private static readonly (string DriverName, HypervisorVendor Vendor, string Description)[] GuestExclusiveDrivers =
    {
        ("vboxguest.sys", HypervisorVendor.VirtualBox, "VirtualBox Guest Integration Driver"),
        ("vboxmouse.sys", HypervisorVendor.VirtualBox, "VirtualBox Pointing Filter Driver"),
        ("vboxsf.sys", HypervisorVendor.VirtualBox, "VirtualBox Shared Folder Driver"),
        ("vboxvideo.sys", HypervisorVendor.VirtualBox, "VirtualBox WDDM Driver"),
        ("vmmouse.sys", HypervisorVendor.VMware, "VMware Synthetic Mouse Driver"),
        ("vmhgfs.sys", HypervisorVendor.VMware, "VMware Host-Guest Filesystem Driver"),
        ("vm3dmp.sys", HypervisorVendor.VMware, "VMware SVGA 3D Driver"),
        ("viostor.sys", HypervisorVendor.QemuKvm, "KVM VirtIO Storage Driver"),
        ("netkvm.sys", HypervisorVendor.QemuKvm, "KVM VirtIO Network Driver"),
        ("xennet.sys", HypervisorVendor.Xen, "Xen Netfront Driver")
    };

    private static readonly (string ProcessName, HypervisorVendor Vendor, string Description)[] KnownProcesses =
    {
        ("vmtoolsd", HypervisorVendor.VMware, "VMware Tools Core Daemon"),
        ("vmusrvc", HypervisorVendor.VMware, "VMware User Service"),
        ("VGAuthService", HypervisorVendor.VMware, "VMware Guest Authentication Service"),
        ("VBoxService", HypervisorVendor.VirtualBox, "VirtualBox Guest Additions Service"),
        ("VBoxTray", HypervisorVendor.VirtualBox, "VirtualBox System Tray Agent"),
        ("qemu-ga", HypervisorVendor.QemuKvm, "QEMU Guest Agent"),
        ("vdagent", HypervisorVendor.QemuKvm, "SPICE VDAgent for QEMU/KVM"),
        ("xenservice", HypervisorVendor.Xen, "Xen Guest Agent Service"),
        ("prl_tools", HypervisorVendor.Parallels, "Parallels Desktop Tools Service"),
        ("prl_cc", HypervisorVendor.Parallels, "Parallels Control Center")
    };

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        // 1. Known Directories
        foreach (var (dir, vendor, desc) in KnownDirectories)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"Filesystem Directory: {desc}",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 10,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"Found hypervisor guest installation directory at: '{dir}'",
                        RawValue: dir
                    ));
                }
            }
            catch
            {
                // Continue
            }
        }

        // 2. Guest-Exclusive Driver Files
        string system32Drivers = Path.Combine(Environment.SystemDirectory, "drivers");
        if (Directory.Exists(system32Drivers))
        {
            foreach (var (driver, vendor, desc) in GuestExclusiveDrivers)
            {
                try
                {
                    string fullPath = Path.Combine(system32Drivers, driver);
                    if (File.Exists(fullPath))
                    {
                        evidence.Add(new EvidenceItem(
                            Name: $"Guest Driver Binary: {driver}",
                            Category: Category,
                            Severity: EvidenceSeverity.Medium,
                            Weight: 8,
                            IsTriggered: true,
                            AssociatedVendor: vendor,
                            Details: $"Found hypervisor guest kernel driver file: '{fullPath}' ({desc})",
                            RawValue: fullPath
                        ));
                    }
                }
                catch
                {
                    // Continue
                }
            }
        }

        // 3. Active Processes
        try
        {
            var runningProcessNames = Process.GetProcesses()
                .Select(p =>
                {
                    try { return p.ProcessName; } catch { return string.Empty; }
                })
                .Where(n => !string.IsNullOrEmpty(n))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var (proc, vendor, desc) in KnownProcesses)
            {
                if (runningProcessNames.Contains(proc))
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"Active Process: {proc}.exe",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 12,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"Active hypervisor guest background daemon running: {proc}.exe ({desc})",
                        RawValue: $"{proc}.exe"
                    ));
                }
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Process Enumeration",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Process check note: {ex.Message}"
            ));
        }

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }
}
