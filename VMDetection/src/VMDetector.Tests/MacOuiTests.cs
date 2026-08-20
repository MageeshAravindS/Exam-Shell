using VMDetector.Core.Models;
using VMDetector.Core.Providers;

namespace VMDetector.Tests;

public class MacOuiTests
{
    [Theory]
    [InlineData("00:05:69:11:22:33", HypervisorVendor.VMware)]
    [InlineData("00-0C-29-AA-BB-CC", HypervisorVendor.VMware)]
    [InlineData("005056C00001", HypervisorVendor.VMware)]
    [InlineData("08:00:27:12:34:56", HypervisorVendor.VirtualBox)]
    [InlineData("00:15:5D:FE:12:34", HypervisorVendor.HyperV)]
    [InlineData("00:16:3E:01:02:03", HypervisorVendor.Xen)]
    [InlineData("52:54:00:12:34:56", HypervisorVendor.QemuKvm)]
    [InlineData("00:1C:42:AA:BB:CC", HypervisorVendor.Parallels)]
    public void MatchMacOui_IdentifiesKnownHypervisorPrefixes(string mac, HypervisorVendor expectedVendor)
    {
        var (vendor, _, matched) = NetworkDetectionProvider.MatchMacOui(mac);
        Assert.True(matched);
        Assert.Equal(expectedVendor, vendor);
    }

    [Fact]
    public void MatchMacOui_NonHypervisorMac_ReturnsNoMatch()
    {
        var (vendor, _, matched) = NetworkDetectionProvider.MatchMacOui("E8:9C:25:01:02:03");
        Assert.False(matched);
        Assert.Equal(HypervisorVendor.None, vendor);
    }

    [Theory]
    [InlineData("VMware Network Adapter VMnet1", "VMware Virtual Ethernet Adapter for VMnet1", true)]
    [InlineData("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", true)]
    [InlineData("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", true)]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", true)]
    [InlineData("Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", true)]
    [InlineData("Ethernet0", "Intel(R) 82574L Gigabit Network Connection", false)]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6 AX200 160MHz", false)]
    public void IsHostSideVirtualSwitch_FiltersHostSwitchesCorrectly(string name, string desc, bool expected)
    {
        bool isHost = NetworkDetectionProvider.IsHostSideVirtualSwitch(name, desc);
        Assert.Equal(expected, isHost);
    }
}

public class CpuIdSignatureTests
{
    [Theory]
    [InlineData("VMwareVMware", HypervisorVendor.VMware, true)]
    [InlineData("Microsoft Hv", HypervisorVendor.HyperV, true)]
    [InlineData("VBoxVBoxVBox", HypervisorVendor.VirtualBox, true)]
    [InlineData("KVMKVMKVM", HypervisorVendor.QemuKvm, true)]
    [InlineData("XenVMMXenVMM", HypervisorVendor.Xen, true)]
    [InlineData("prls hyperv", HypervisorVendor.Parallels, true)]
    [InlineData("bhyve bhyve", HypervisorVendor.Bhyve, true)]
    [InlineData("TCGTCGTCGTCG", HypervisorVendor.QemuKvm, true)]
    [InlineData("GenuineIntel", HypervisorVendor.Unknown, false)]
    [InlineData("AuthenticAMD", HypervisorVendor.Unknown, false)]
    public void ParseHypervisorSignature_ClassifiesCorrectly(string sig, HypervisorVendor expectedVendor, bool expectedIsKnown)
    {
        var (vendor, isKnown) = CpuIdDetectionProvider.ParseHypervisorSignature(sig);
        Assert.Equal(expectedVendor, vendor);
        Assert.Equal(expectedIsKnown, isKnown);
    }
}
