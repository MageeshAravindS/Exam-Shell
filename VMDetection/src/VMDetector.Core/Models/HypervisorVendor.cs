namespace VMDetector.Core.Models;

public enum HypervisorVendor
{
    None,
    Unknown,
    VMware,
    VirtualBox,
    HyperV,
    QemuKvm,
    Xen,
    Parallels,
    Bhyve,
    AmazonEC2,
    GoogleComputeEngine,
    AzureVm
}

public static class HypervisorVendorExtensions
{
    public static string ToFriendlyName(this HypervisorVendor vendor) => vendor switch
    {
        HypervisorVendor.None => "Bare Metal Hardware",
        HypervisorVendor.Unknown => "Generic / Unknown Hypervisor",
        HypervisorVendor.VMware => "VMware (Workstation / ESXi)",
        HypervisorVendor.VirtualBox => "Oracle VirtualBox",
        HypervisorVendor.HyperV => "Microsoft Hyper-V",
        HypervisorVendor.QemuKvm => "QEMU / KVM",
        HypervisorVendor.Xen => "Xen Hypervisor",
        HypervisorVendor.Parallels => "Parallels Desktop",
        HypervisorVendor.Bhyve => "FreeBSD bhyve",
        HypervisorVendor.AmazonEC2 => "Amazon Web Services (AWS EC2 / Nitro)",
        HypervisorVendor.GoogleComputeEngine => "Google Compute Engine (GCE)",
        HypervisorVendor.AzureVm => "Microsoft Azure Virtual Machine",
        _ => vendor.ToString()
    };
}
