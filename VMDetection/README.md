# Windows VM & Hypervisor Detector (`VMDetector`)

A high-precision, user-mode Windows application and CLI utility designed to determine whether it is executing inside a virtual machine (VMware, Oracle VirtualBox, Microsoft Hyper-V, QEMU/KVM, Xen, Parallels, Cloud VMs) or directly on bare-metal hardware.

---

## Key Capabilities & Detection Layers

`VMDetector` uses a 7-layer multi-signal scoring model that aggregates hardware, firmware, OS registry, device drivers, and instruction execution metrics:

| Category | Probes & Detection Mechanism | Max Weight |
|---|---|---|
| **CPU & Hypervisor** | `CPUID.1:ECX[31]` hypervisor present bit, `CPUID.40000000h` signature leaf (`VMwareVMware`, `Microsoft Hv`, `VBoxVBox`, `KVMKVMKVM`, `XenVMM`), CPU brand string inspection | **55 pts** |
| **Firmware / SMBIOS / ACPI** | `GetSystemFirmwareTable` (`RSMB` binary table parsing, `DSDT`/`FACP` ACPI OEM tables, `Win32_BIOS`, `Win32_ComputerSystem`) | **35 pts** |
| **System Registry** | System & Video BIOS keys, `Disk\Enum` virtual disk identifiers (`VMware Virtual disk`, `VBOX HARDDISK`), hypervisor service keys (`vmci`, `VBoxGuest`, `vmbus`, `hyperkbd`) | **30 pts** |
| **Devices & Drivers** | Video controllers (VMware SVGA 3D, VirtualBox Graphics Adapter, Hyper-V Video), virtual PnP entities, sound devices | **20 pts** |
| **Network & MAC OUI** | Physical network adapter MAC OUI prefix matching against IEEE vendor blocks (VMware `00:50:56`, VirtualBox `08:00:27`, Hyper-V `00:15:5D`, Xen `00:16:3E`, QEMU `52:54:00`, Parallels `00:1C:42`) | **15 pts** |
| **Filesystem & Processes** | Guest tools installation directories, kernel `.sys` driver binaries, active daemon processes (`vmtoolsd.exe`, `VBoxService.exe`, `qemu-ga.exe`, `prl_tools.exe`) | **15 pts** |
| **Timing Anomalies** | Execution latency / trap overhead measurement on virtualized instructions (median & P90 CPUID VM-exit delay) | **5 pts** |

---

## Project Structure

```
VMDetectionService/
├── src/
│   ├── VMDetector.Core/              # Reusable detection engine, providers & scoring models
│   │   ├── Interfaces/               # IVmDetectionProvider
│   │   ├── Models/                   # DetectionResult, Verdict, EvidenceItem, HypervisorVendor
│   │   ├── Providers/                # 7 detection providers (CPUID, SMBIOS, Registry, etc.)
│   │   └── Scoring/                  # Multi-signal weighted aggregator & vendor arbitration
│   ├── VMDetector.Cli/               # Cross-platform Windows CLI tool (vmdetector.exe)
│   ├── VMDetector.UI/                # Modern WPF Dashboard GUI
│   └── VMDetector.Tests/             # Unit tests (xUnit)
├── VMDetector.sln
└── README.md
```

---

## CLI Usage

Run the CLI directly or publish it as a single self-contained executable:

```powershell
# Interactive colored report
dotnet run --project src/VMDetector.Cli

# JSON output for CI/CD and automation
dotnet run --project src/VMDetector.Cli -- --json

# Verbose output with raw registers & negative probes
dotnet run --project src/VMDetector.Cli -- --verbose

# Quiet mode (exit code only: 0 = Bare Metal, 1 = VM detected)
dotnet run --project src/VMDetector.Cli -- --quiet
```

### Exit Codes
- `0`: Bare metal hardware
- `1`: Virtual Machine or Suspected VM detected
- `2`: Scan execution error

---

## WPF Dashboard

Launch the GUI application:

```powershell
dotnet run --project src/VMDetector.UI
```

### GUI Features
- **Hero Verdict Badge**: Clear visual confirmation of hardware status (`BARE METAL HARDWARE` vs `VIRTUAL MACHINE DETECTED`).
- **Confidence Meter**: Percentage gauge (0.0% to 100.0%) indicating certainty.
- **Category Cards**: Real-time point breakdown across all 7 detection categories.
- **Evidence Explorer**: Search, filter, and inspect detailed diagnostic evidence and raw register/WMI values.
- **Export Report**: Export full diagnostic results to **JSON**, **Markdown (.md)**, or **Plain Text (.txt)**.

---

## Publishing Self-Contained Executable

To produce a single standalone `.exe` with zero runtime requirements:

```powershell
# Single-file CLI
dotnet publish src/VMDetector.Cli/VMDetector.Cli.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o build/cli

# Single-file WPF GUI
dotnet publish src/VMDetector.UI/VMDetector.UI.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o build/gui
```

---

## Limitations & Threat Model

- **Unhardened vs Hardened VMs**: This tool is designed to detect default and unhardened hypervisors through comprehensive multi-signal aggregation. Highly custom adversarial setups (e.g. custom patched hypervisors that spoof CPUID, SMBIOS, and ACPI tables) may suppress individual signals; however, aggregating multiple layers significantly increases detection resilience.
- **Admin Rights**: Not required. All detection probes run safely in unprivileged user mode.
