using System.Text;
using VMDetector.Core.Models;
using VMDetector.Core.Providers;

namespace VMDetector.Tests;

public class SmbiosParserTests
{
    [Fact]
    public void ClassifyFirmwareString_MatchesCommonHypervisors()
    {
        Assert.Equal(HypervisorVendor.VMware, SmbiosDetectionProvider.ClassifyFirmwareString("VMware, Inc.").Vendor);
        Assert.Equal(HypervisorVendor.VirtualBox, SmbiosDetectionProvider.ClassifyFirmwareString("innotek GmbH VirtualBox").Vendor);
        Assert.Equal(HypervisorVendor.HyperV, SmbiosDetectionProvider.ClassifyFirmwareString("Microsoft Corporation Virtual Machine").Vendor);
        Assert.Equal(HypervisorVendor.QemuKvm, SmbiosDetectionProvider.ClassifyFirmwareString("QEMU Standard PC (Q35 + ICH9, 2009)").Vendor);
        Assert.Equal(HypervisorVendor.AmazonEC2, SmbiosDetectionProvider.ClassifyFirmwareString("Amazon EC2 Nitro").Vendor);
        Assert.Equal(HypervisorVendor.GoogleComputeEngine, SmbiosDetectionProvider.ClassifyFirmwareString("Google Cloud Compute Engine").Vendor);
        Assert.Equal(HypervisorVendor.None, SmbiosDetectionProvider.ClassifyFirmwareString("ASUSTeK COMPUTER INC.").Vendor);
    }

    [Fact]
    public void ParseSmbiosStructures_ExtractsFormattedAndStringDataCorrectly()
    {
        // Build synthetic Type 1 (System Information) structure:
        // Type: 1, Length: 27, Handle: 0x0001
        // Manufacturer index: 1 ("VMware, Inc.")
        // Product name index: 2 ("VMware Virtual Platform")
        // Version index: 3 ("None")
        // Serial index: 4 ("VMware-42 1a 2b...")
        var bytes = new List<byte>();

        // Type 1 header
        bytes.Add(1);  // Type
        bytes.Add(27); // Length
        bytes.Add(0x01); bytes.Add(0x00); // Handle

        // Structure fields
        bytes.Add(1); // Mfg str index
        bytes.Add(2); // Product str index
        bytes.Add(3); // Version str index
        bytes.Add(4); // Serial str index

        // Pad up to length 27
        while (bytes.Count < 27)
        {
            bytes.Add(0);
        }

        // Strings
        bytes.AddRange(Encoding.ASCII.GetBytes("VMware, Inc."));
        bytes.Add(0);
        bytes.AddRange(Encoding.ASCII.GetBytes("VMware Virtual Platform"));
        bytes.Add(0);
        bytes.AddRange(Encoding.ASCII.GetBytes("None"));
        bytes.Add(0);
        bytes.AddRange(Encoding.ASCII.GetBytes("VMware-42 1a 2b"));
        bytes.Add(0);
        bytes.Add(0); // Double null end of structure

        // End of table structure (Type 127)
        bytes.Add(127);
        bytes.Add(4);
        bytes.Add(0xFF); bytes.Add(0xFF);
        bytes.Add(0); bytes.Add(0);

        var parsed = SmbiosDetectionProvider.ParseSmbiosStructures(bytes.ToArray(), 0);

        Assert.True(parsed.ContainsKey("SystemManufacturer"));
        Assert.Equal("VMware, Inc.", parsed["SystemManufacturer"]);
        Assert.Equal("VMware Virtual Platform", parsed["SystemProductName"]);
        Assert.Equal("VMware-42 1a 2b", parsed["SystemSerialNumber"]);
    }
}
