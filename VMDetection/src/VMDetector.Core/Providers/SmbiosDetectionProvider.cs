using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using VMDetector.Core.Interfaces;
using VMDetector.Core.Models;

namespace VMDetector.Core.Providers;

public class SmbiosDetectionProvider : IVmDetectionProvider
{
    public string ProviderName => "SMBIOS & ACPI Firmware Inspection";
    public DetectionCategory Category => DetectionCategory.FirmwareSmbios;

    private const uint ProviderRsmb = 0x52534D42; // 'RSMB'
    private const uint ProviderAcpi = 0x41435049; // 'ACPI'

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(
        uint firmwareTableProviderSignature,
        uint firmwareTableId,
        IntPtr pFirmwareTableBuffer,
        uint bufferSize);

    public Task<IReadOnlyList<EvidenceItem>> RunCheckAsync(CancellationToken cancellationToken = default)
    {
        var evidence = new List<EvidenceItem>();

        // 1. Inspect Raw SMBIOS via GetSystemFirmwareTable('RSMB')
        InspectRawSmbios(evidence);

        // 2. Inspect ACPI Tables (e.g. DSDT / FACP OEM IDs)
        InspectAcpiTables(evidence);

        // 3. Fallback / Supplemental WMI System & BIOS inspection
        InspectWmiFirmware(evidence);

        return Task.FromResult<IReadOnlyList<EvidenceItem>>(evidence);
    }

    private void InspectRawSmbios(List<EvidenceItem> evidence)
    {
        try
        {
            uint bufferSize = GetSystemFirmwareTable(ProviderRsmb, 0, IntPtr.Zero, 0);
            if (bufferSize == 0)
            {
                evidence.Add(new EvidenceItem(
                    Name: "Raw SMBIOS Firmware Table Access",
                    Category: Category,
                    Severity: EvidenceSeverity.Info,
                    Weight: 0,
                    IsTriggered: false,
                    AssociatedVendor: HypervisorVendor.None,
                    Details: "Unable to query 'RSMB' system firmware table via Win32 API."
                ));
                return;
            }

            IntPtr pBuffer = Marshal.AllocHGlobal((int)bufferSize);
            try
            {
                uint bytesRead = GetSystemFirmwareTable(ProviderRsmb, 0, pBuffer, bufferSize);
                if (bytesRead > 8)
                {
                    byte[] tableData = new byte[bytesRead];
                    Marshal.Copy(pBuffer, tableData, 0, (int)bytesRead);

                    // Offset 8 onwards is the SMBIOS structure table
                    var parsedStrings = ParseSmbiosStructures(tableData, 8);
                    CheckSmbiosStrings(parsedStrings, evidence);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(pBuffer);
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "Raw SMBIOS Parsing",
                Category: Category,
                Severity: EvidenceSeverity.Low,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"Error during raw SMBIOS parsing: {ex.Message}"
            ));
        }
    }

    public static Dictionary<string, string> ParseSmbiosStructures(byte[] rawData, int offset)
    {
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int cursor = offset;

        while (cursor < rawData.Length - 4)
        {
            byte type = rawData[cursor];
            byte length = rawData[cursor + 1];

            if (length < 4 || cursor + length > rawData.Length)
                break;

            // Extract strings for this structure
            int stringCursor = cursor + length;
            var structureStrings = new List<string>();
            while (stringCursor < rawData.Length)
            {
                if (rawData[stringCursor] == 0)
                {
                    stringCursor++;
                    if (stringCursor < rawData.Length && rawData[stringCursor] == 0)
                    {
                        stringCursor++; // End of structure strings (\0\0)
                        break;
                    }
                    continue;
                }

                int strStart = stringCursor;
                while (stringCursor < rawData.Length && rawData[stringCursor] != 0)
                {
                    stringCursor++;
                }

                string str = Encoding.ASCII.GetString(rawData, strStart, stringCursor - strStart).Trim();
                structureStrings.Add(str);

                if (stringCursor < rawData.Length && rawData[stringCursor] == 0)
                {
                    stringCursor++;
                    if (stringCursor < rawData.Length && rawData[stringCursor] == 0)
                    {
                        stringCursor++;
                        break;
                    }
                }
            }

            // Map string index helper
            string GetStr(int strIndex)
            {
                if (strIndex > 0 && strIndex <= structureStrings.Count)
                    return structureStrings[strIndex - 1];
                return string.Empty;
            }

            switch (type)
            {
                case 0: // BIOS Information
                    if (length >= 18)
                    {
                        results["BiosVendor"] = GetStr(rawData[cursor + 4]);
                        results["BiosVersion"] = GetStr(rawData[cursor + 5]);
                        results["BiosReleaseDate"] = GetStr(rawData[cursor + 8]);
                    }
                    break;

                case 1: // System Information
                    if (length >= 25)
                    {
                        results["SystemManufacturer"] = GetStr(rawData[cursor + 4]);
                        results["SystemProductName"] = GetStr(rawData[cursor + 5]);
                        results["SystemVersion"] = GetStr(rawData[cursor + 6]);
                        results["SystemSerialNumber"] = GetStr(rawData[cursor + 7]);
                        results["SystemFamily"] = length >= 27 ? GetStr(rawData[cursor + 26]) : string.Empty;
                    }
                    break;

                case 2: // Baseboard Information
                    if (length >= 8)
                    {
                        results["BoardManufacturer"] = GetStr(rawData[cursor + 4]);
                        results["BoardProduct"] = GetStr(rawData[cursor + 5]);
                        results["BoardVersion"] = GetStr(rawData[cursor + 6]);
                        results["BoardSerialNumber"] = GetStr(rawData[cursor + 7]);
                    }
                    break;

                case 3: // System Enclosure / Chassis
                    if (length >= 9)
                    {
                        results["ChassisManufacturer"] = GetStr(rawData[cursor + 4]);
                        results["ChassisVersion"] = GetStr(rawData[cursor + 6]);
                        results["ChassisSerialNumber"] = GetStr(rawData[cursor + 7]);
                        results["ChassisAssetTag"] = GetStr(rawData[cursor + 8]);
                    }
                    break;

                case 127: // End-of-Table
                    cursor = rawData.Length;
                    continue;
            }

            cursor = stringCursor;
        }

        return results;
    }

    private void CheckSmbiosStrings(Dictionary<string, string> smbios, List<EvidenceItem> evidence)
    {
        var targetFields = new[]
        {
            ("System Information (Manufacturer)", "SystemManufacturer"),
            ("System Information (Product Name)", "SystemProductName"),
            ("System Information (Version / Family)", "SystemVersion"),
            ("BIOS Information (Vendor)", "BiosVendor"),
            ("BIOS Information (Version)", "BiosVersion"),
            ("Baseboard Information (Manufacturer)", "BoardManufacturer"),
            ("Baseboard Information (Product)", "BoardProduct"),
            ("Chassis / Enclosure (Manufacturer)", "ChassisManufacturer")
        };

        foreach (var (label, key) in targetFields)
        {
            if (smbios.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
            {
                var (vendor, matched) = ClassifyFirmwareString(val);
                if (matched)
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"SMBIOS: {label}",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 20,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"SMBIOS table contains hypervisor artifact in '{key}': \"{val}\"",
                        RawValue: val
                    ));
                }
                else
                {
                    evidence.Add(new EvidenceItem(
                        Name: $"SMBIOS: {label}",
                        Category: Category,
                        Severity: EvidenceSeverity.Info,
                        Weight: 0,
                        IsTriggered: false,
                        AssociatedVendor: HypervisorVendor.None,
                        Details: $"Hardware string verified: \"{val}\"",
                        RawValue: val
                    ));
                }
            }
        }
    }

    private void InspectAcpiTables(List<EvidenceItem> evidence)
    {
        try
        {
            // Query 'FACP' / 'DSDT' ACPI table signatures
            uint dsdtSig = 0x54445344; // 'DSDT'
            uint facpSig = 0x50434146; // 'FACP'

            foreach (var (sig, name) in new[] { (dsdtSig, "DSDT"), (facpSig, "FACP") })
            {
                uint bufferSize = GetSystemFirmwareTable(ProviderAcpi, sig, IntPtr.Zero, 0);
                if (bufferSize > 36)
                {
                    IntPtr pBuffer = Marshal.AllocHGlobal((int)bufferSize);
                    try
                    {
                        uint read = GetSystemFirmwareTable(ProviderAcpi, sig, pBuffer, bufferSize);
                        if (read >= 36)
                        {
                            byte[] header = new byte[36];
                            Marshal.Copy(pBuffer, header, 0, 36);

                            // OEM ID: offset 10 (6 bytes), OEM Table ID: offset 16 (8 bytes), Creator ID: offset 28 (4 bytes)
                            string oemId = Encoding.ASCII.GetString(header, 10, 6).Trim();
                            string oemTableId = Encoding.ASCII.GetString(header, 16, 8).Trim();
                            string creatorId = Encoding.ASCII.GetString(header, 28, 4).Trim();

                            string combined = $"{oemId} {oemTableId} {creatorId}";
                            var (vendor, detected) = ClassifyFirmwareString(combined);

                            evidence.Add(new EvidenceItem(
                                Name: $"ACPI {name} OEM Signature",
                                Category: Category,
                                Severity: detected ? EvidenceSeverity.High : EvidenceSeverity.Info,
                                Weight: detected ? 15 : 0,
                                IsTriggered: detected,
                                AssociatedVendor: vendor,
                                Details: detected
                                    ? $"ACPI {name} OEM table identifies hypervisor: '{combined}' ({vendor.ToFriendlyName()})"
                                    : $"ACPI {name} OEM header: '{combined}'",
                                RawValue: combined
                            ));
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(pBuffer);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            evidence.Add(new EvidenceItem(
                Name: "ACPI Table Probes",
                Category: Category,
                Severity: EvidenceSeverity.Info,
                Weight: 0,
                IsTriggered: false,
                AssociatedVendor: HypervisorVendor.None,
                Details: $"ACPI query note: {ex.Message}"
            ));
        }
    }

    private void InspectWmiFirmware(List<EvidenceItem> evidence)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Manufacturer, Model, SystemType FROM Win32_ComputerSystem");
            foreach (ManagementObject mo in searcher.Get())
            {
                string manufacturer = mo["Manufacturer"]?.ToString() ?? "";
                string model = mo["Model"]?.ToString() ?? "";

                var (mfgVendor, mfgHit) = ClassifyFirmwareString(manufacturer);
                var (mdlVendor, mdlHit) = ClassifyFirmwareString(model);

                if (mfgHit || mdlHit)
                {
                    var vendor = mfgHit ? mfgVendor : mdlVendor;
                    evidence.Add(new EvidenceItem(
                        Name: "WMI Win32_ComputerSystem",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 20,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"WMI reports virtual system: Manufacturer='{manufacturer}', Model='{model}'",
                        RawValue: $"{manufacturer} / {model}"
                    ));
                }
            }
        }
        catch
        {
            // WMI might be restricted/unavailable in certain sandbox environments
        }

        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Manufacturer, SerialNumber, Version FROM Win32_BIOS");
            foreach (ManagementObject mo in searcher.Get())
            {
                string biosMfg = mo["Manufacturer"]?.ToString() ?? "";
                string biosVer = mo["Version"]?.ToString() ?? "";
                string biosSerial = mo["SerialNumber"]?.ToString() ?? "";

                var (vMfg, hitMfg) = ClassifyFirmwareString(biosMfg);
                var (vVer, hitVer) = ClassifyFirmwareString(biosVer);
                var (vSer, hitSer) = ClassifyFirmwareString(biosSerial);

                if (hitMfg || hitVer || hitSer)
                {
                    var vendor = hitMfg ? vMfg : (hitVer ? vVer : vSer);
                    evidence.Add(new EvidenceItem(
                        Name: "WMI Win32_BIOS",
                        Category: Category,
                        Severity: EvidenceSeverity.High,
                        Weight: 15,
                        IsTriggered: true,
                        AssociatedVendor: vendor,
                        Details: $"WMI BIOS records hypervisor signature: Vendor='{biosMfg}', Version='{biosVer}', Serial='{biosSerial}'",
                        RawValue: $"{biosMfg} / {biosVer} / {biosSerial}"
                    ));
                }
            }
        }
        catch
        {
            // Ignore WMI errors
        }
    }

    public static (HypervisorVendor Vendor, bool Matched) ClassifyFirmwareString(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return (HypervisorVendor.None, false);

        string s = input.ToUpperInvariant();

        if (s.Contains("VMWARE") || s.Contains("VMW"))
            return (HypervisorVendor.VMware, true);

        if (s.Contains("VIRTUALBOX") || s.Contains("INNOTEK") || s.Contains("VBOX"))
            return (HypervisorVendor.VirtualBox, true);

        if (s.Contains("MICROSOFT CORPORATION VIRTUAL") || s.Contains("HYPER-V") || s.Contains("VIRTUAL MACHINE"))
            return (HypervisorVendor.HyperV, true);

        if (s.Contains("QEMU") || s.Contains("BOCHS") || s.Contains("KVM") || s.Contains("STANDARD PC (Q35") || s.Contains("STANDARD PC (I440FX"))
            return (HypervisorVendor.QemuKvm, true);

        if (s.Contains("XEN") || s.Contains("HVM DOMU"))
            return (HypervisorVendor.Xen, true);

        if (s.Contains("PARALLELS"))
            return (HypervisorVendor.Parallels, true);

        if (s.Contains("AMAZON EC2") || s.Contains("AMAZON.COM") || s.Contains("NITRO"))
            return (HypervisorVendor.AmazonEC2, true);

        if (s.Contains("GOOGLE") || s.Contains("GOOGLE CLOUD") || s.Contains("GCE"))
            return (HypervisorVendor.GoogleComputeEngine, true);

        if (s.Contains("AZURE") || s.Contains("MSAZURE"))
            return (HypervisorVendor.AzureVm, true);

        return (HypervisorVendor.None, false);
    }
}
