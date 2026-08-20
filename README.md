# ExamShell

ExamShell is a secure, kiosk-mode examination environment and lockdown browser built for Windows on .NET 8, WPF, and Microsoft Edge WebView2. It enforces physical hardware verification, kernel-level shortcut interception, display capture prevention, process restriction, and strict network perimeter controls for high-stakes online examinations.

---

## Architecture Overview

ExamShell is architected into modular components separating the security supervisor, the hardened browser host, the administrator CLI, and hardware detection modules:

- **ExamShell.Watchdog (Supervisor)**: The preflight security master. It performs hardware environment scans, engages kernel keyboard filter drivers, isolates the desktop environment (suppressing `explorer.exe`), and launches/supervises the shell session.
- **ExamShell.App (Browser Shell)**: The full-screen lockdown client. Hosts Microsoft Edge WebView2 within a restricted boundary, enforces Win32 display affinity to prevent screen recording, and manages authenticated single sign-on flows.
- **ExamShell.Core**: Shared security foundation providing Win32/WMI abstractions, HMAC-SHA256 configuration signing, process allowlisting/blocklisting, low-level hooks, and structured JSON audit logging.
- **ExamShell.Installer**: Standalone setup application that automates driver registration, Edge WebView2 verification, file deployment, and desktop shortcut generation.
- **ExamShell.Cli**: Administrative tool for inspecting system status, managing configuration profiles, generating cryptographic signatures, and tailing audit logs.
- **VMDetector.Core**: Deep multi-layer virtual machine detection library evaluating hardware signatures, hypervisor CPUID leaves, firmware tables (SMBIOS/ACPI), device identifiers, and timing metrics.

---

## Security Features

### 1. Hardware & Environment Validation
- **Multi-Layer VM Detection**: Evaluates 7 distinct hardware and hypervisor indicators before allowing launch. Execution inside virtual machines is rejected by default (can be overridden for testing via `--allow-vm`).
- **Display Topology Enforcement**: Restricts exam sessions to single-monitor configurations to prevent external displays and hardware screen-splitting.
- **Remote Session Detection**: Blocks execution under Remote Desktop Protocol (RDP), Citrix, and terminal services.

### 2. Keyboard & Shortcut Suppression
- **Kernel-Level Filter Driver (Interception)**: Interfaces with the Interception kernel driver to filter and drop `Ctrl+Alt+Del` (Secure Attention Sequence), Windows Keys, and `Alt+Tab` before user-mode input queues receive them.
- **Low-Level User-Mode Hook**: Serves as a secondary barrier suppressing navigation shortcuts, developer tools, function keys (`F1`–`F12`), and context menus while whitelisting authorized commands (e.g., `Ctrl+R` for page reload).
- **Desktop Lockdown**: Forcefully suspends and terminates `explorer.exe` during the exam session and ensures automated recovery upon teardown.

### 3. Screen Capture & Recording Prevention
- **Hardware Display Affinity**: Configures Win32 display affinity (`WDA_EXCLUDEFROMCAPTURE = 0x11` with fallback to `WDA_MONITOR = 0x01`) across top-level and child rendering windows. The shell appears black or transparent to screen recording, streaming, and window capture APIs.
- **DWM Topology Hook**: Monitors `WM_DISPLAYCHANGE` messages to re-apply display affinity dynamically if screen resolution or graphics drivers reset.
- **Process Denylist Monitor**: Active WMI and polling supervisors detect and terminate screen capture tools (e.g., OBS Studio, Camtasia, Bandicam, Zoom, Discord, AnyDesk, TeamViewer).

### 4. Browser Perimeter Security
- **Domain Matching & OAuth Handling**: Enforces navigation boundaries restricted to authorized exam portals and identity provider domains (e.g., Google Workspace SSO). Unauthorized navigation and external popups are blocked.
- **Session Isolation**: Exam browser sessions utilize isolated ephemeral user data folders cleared upon session conclusion.

---

## Prerequisites

- **Operating System**: Windows 10 (64-bit, Version 1809 or higher) or Windows 11.
- **Development Toolchain**: .NET 8.0 SDK (x64) and Visual Studio 2022 / JetBrains Rider / VS Code.
- **Runtime**: Microsoft Edge WebView2 Runtime (automatically downloaded and installed if not present).

---

## Installation & Deployment

### End-User Installation (Single Installer)
1. Download or locate `ExamShell-Setup.exe`.
2. Run `ExamShell-Setup.exe` with Administrator privileges.
3. The wizard will execute the following automated steps:
   - Install and register the Interception keyboard filter driver.
   - Verify presence of the Microsoft Edge WebView2 Runtime (downloading and silently installing if missing).
   - Deploy application binaries to `C:\Program Files\ExamShell\`.
   - Create a desktop shortcut (`ExamShell.lnk`).
4. Click **Launch ExamShell** to start the secure environment.

### Command-Line Arguments

The supervisor binary (`ExamShell.Watchdog.exe`) and shell host (`ExamShell.App.exe`) support the following flags:

| Argument | Description |
|---|---|
| `--supervisor` | Runs the full supervisor lifecycle (preflight checks, driver engagement, explorer suppression). |
| `--dev` | Enables Developer Mode (disables explorer lockdown, allows `Ctrl+Shift+F12` exit hotkey). |
| `--allow-vm` | Bypasses virtual machine detection to permit execution inside VM environments for testing. |
| `--config <path>` | Loads a specific signed configuration file instead of the default `ExamShellConfig.json`. |

---

## Building from Source

To compile the entire solution, run automated tests, and package the distribution bundle:

```powershell
# 1. Restore and build the solution
dotnet build ExamShell.sln -c Release

# 2. Run unit tests
dotnet test

# 3. Build standalone distribution bundle and single-file setup installer
powershell -ExecutionPolicy Bypass -File .\build_dist.ps1
```

The build script produces the following outputs in `dist/`:
- `dist/ExamShell-Setup.exe`: Standalone single-file setup installer.
- `dist/ExamShell-Release/`: Standalone application bundle with executables, native drivers, signed configuration, and launcher scripts.

---

## Configuration Management

Exam configurations are stored in JSON format and signed using HMAC-SHA256:

```json
{
  "PrimaryUrl": "https://ps.bitsathy.ac.in",
  "AllowedAuthDomains": [
    "accounts.google.com",
    "accounts.google.co.in",
    "accounts.youtube.com",
    "ssl.gstatic.com",
    "apis.google.com",
    "gstatic.com"
  ],
  "SingleMonitorOnly": true,
  "BlockUsbStorage": false,
  "DebugMode": false,
  "CaptureProtection": {
    "Mode": "block",
    "BlockedProcessNames": [
      "obs64.exe",
      "obs32.exe",
      "camtasia.exe",
      "bandicam.exe",
      "fraps.exe",
      "screenrec.exe",
      "teamviewer.exe",
      "anydesk.exe",
      "chromeremotedesktophost.exe",
      "zoom.exe",
      "msteams.exe",
      "discord.exe",
      "xsplit.core.exe"
    ]
  }
}
```

To modify settings and re-sign configuration using the CLI:

```powershell
# Set primary URL and re-sign
dotnet run --project src/ExamShell.Cli/ExamShell.Cli.csproj -- config set --allowed-url "https://portal.university.edu"

# Add a process to the capture blocklist
dotnet run --project src/ExamShell.Cli/ExamShell.Cli.csproj -- config set --blocked-process "custom_recorder.exe"
```

---

## License

This project is licensed under the MIT License.
