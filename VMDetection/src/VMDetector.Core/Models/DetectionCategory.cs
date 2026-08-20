namespace VMDetector.Core.Models;

public enum DetectionCategory
{
    Cpu,
    FirmwareSmbios,
    Registry,
    DevicesAndDrivers,
    Network,
    FilesystemAndProcesses,
    TimingAnomalies
}

public static class DetectionCategoryExtensions
{
    public static string ToFriendlyName(this DetectionCategory category) => category switch
    {
        DetectionCategory.Cpu => "CPU & Hypervisor Leaves",
        DetectionCategory.FirmwareSmbios => "SMBIOS / ACPI Firmware",
        DetectionCategory.Registry => "System Registry Artifacts",
        DetectionCategory.DevicesAndDrivers => "Devices, PnP & Drivers",
        DetectionCategory.Network => "Network & MAC OUI",
        DetectionCategory.FilesystemAndProcesses => "Guest Tools & Processes",
        DetectionCategory.TimingAnomalies => "Timing & Instruction Latency",
        _ => category.ToString()
    };
}
