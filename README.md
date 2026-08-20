# ExamShell

ExamShell is a secure, kiosk-mode examination environment and lockdown browser built for Windows on .NET 8, WPF, and Microsoft Edge WebView2. It enforces physical hardware verification, kernel-level shortcut interception, display capture prevention, process restriction, and strict network perimeter controls for high-stakes online examinations.

---

## Architecture Overview

ExamShell is architected into modular components separating the security supervisor, the hardened browser host, the administrator CLI, and hardware detection modules:

- **ExamShell.Watchdog (Supervisor)**: The preflight security master. It performs hardware environment scans, engages kernel keyboard filter drivers, isolates the desktop environment (suppressing `explorer.exe`), and launches/supervises the shell session.
- **ExamShell.App (Browser Shell)**: The full-screen lockdown client. Hosts Microsoft Edge WebView2 within a restricted boundary, enforces Win32 display affinity to prevent screen recording, and manages authenticated single sign-on flows.
- **ExamShell.Core**: Shared security foundation providing Win32/WMI abstractions, HMAC-SHA256 configuration signing, process allowlisting/blocklisting, RFC 6238 TOTP verification, low-level hooks, and structured JSON audit logging.
- **ExamShell.Installer**: Standalone setup application that automates driver registration, Edge WebView2 verification, file deployment, and desktop shortcut generation. Also provides complete uninstallation functionality (`--uninstall`).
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

### 4. Invigilator Authorization & TOTP Termination
- **Escape Key Intercept**: Pressing `Esc` triggers a secure Invigilator Authorization modal requiring a dynamic 6-digit Time-based One-Time Password (TOTP).
- **RFC 6238 Standard**: Fully compatible with Google Authenticator, Microsoft Authenticator, and Authy.
- **Default Base32 Secret**: `JBSWY3DPEHPK3PXP` (configurable in `ExamShellConfig.json`).

### 5. Browser Perimeter Security
- **Domain Matching & OAuth Handling**: Enforces navigation boundaries restricted to authorized exam portals and identity provider domains (e.g., Google Workspace SSO). Unauthorized navigation and external popups are blocked.
- **Session Isolation**: Exam browser sessions utilize isolated ephemeral user data folders cleared upon session conclusion.

---

## Developer & CLI Reference

### Runtime Arguments (Supervisor & Shell Host)

The supervisor binary (`ExamShell.Watchdog.exe`) and shell host (`ExamShell.App.exe`) support the following command-line flags:

| Flag | Description |
|---|---|
| `--supervisor` | Runs the full supervisor lifecycle: hardware preflight, kernel driver filter, explorer suppression, and process supervision. |
| `--dev` | Enables Developer Mode: disables explorer suppression, bypasses single-monitor checks, enables `Ctrl+Shift+F12` dev exit hotkey, and accepts bypass OTPs (`000000` / `123456`). |
| `--allow-vm` / `--skip-vm-check` | Bypasses bare-metal VM verification to permit debugging and testing inside VirtualBox, VMware, Hyper-V, or QEMU. |
| `--config <path>` | Loads a specific signed configuration JSON profile instead of the default `ExamShellConfig.json`. |

#### Example Developer Commands:
```powershell
# Run in dev mode inside a virtual machine
ExamShell.Watchdog.exe --dev --allow-vm

# Run supervisor with custom exam profile
ExamShell.Watchdog.exe --supervisor --config "C:\Exams\FinalExamProfile.json"

# Launch raw browser shell directly in dev mode
ExamShell.App.exe --dev --allow-vm
```

---

### Admin CLI Tool (`ExamShell.Cli.exe`)

The administrative CLI manages configuration profiles, cryptographic HMAC-SHA256 signatures, and log auditing.

```powershell
# 1. Initialize a new default configuration and cryptographically sign it
dotnet run --project src/ExamShell.Cli -- config init --out ExamShellConfig.json

# 2. Verify the authenticity and integrity of a configuration file
dotnet run --project src/ExamShell.Cli -- config verify --in ExamShellConfig.json

# 3. Sign an existing or edited configuration file
dotnet run --project src/ExamShell.Cli -- config sign --in ExamShellConfig.json --out ExamShellConfig.json

# 4. Modify settings in configuration profile
dotnet run --project src/ExamShell.Cli -- config set --allowed-url "https://portal.university.edu"
dotnet run --project src/ExamShell.Cli -- config set --debug-mode true

# 5. Whitelist an auxiliary application for developer / exam use
dotnet run --project src/ExamShell.Cli -- config add-app --name "VS Code" --path "C:\Program Files\Microsoft VS Code\Code.exe"

# 6. Check system security, monitor topology, and hardware state
dotnet run --project src/ExamShell.Cli -- status

# 7. Tail structured audit logs in real time
dotnet run --project src/ExamShell.Cli -- logs tail --lines 50

# 8. Export session logs for audit analysis
dotnet run --project src/ExamShell.Cli -- logs export --out "C:\Logs\SessionAudit.jsonl"
```

---

## Configuration Schema

Configurations are stored in JSON format and signed using HMAC-SHA256:

```json
{
  "schemaVersion": 1,
  "primaryUrl": "https://ps.bitsathy.ac.in",
  "allowedAuthDomains": [
    "accounts.google.com",
    "accounts.google.co.in",
    "accounts.youtube.com",
    "*.google.com",
    "*.googleapis.com",
    "*.gstatic.com",
    "*.googleusercontent.com"
  ],
  "debugMode": false,
  "singleMonitorOnly": true,
  "blockUsbStorage": false,
  "wipeProfileOnExit": true,
  "adminTotpSecret": "JBSWY3DPEHPK3PXP",
  "captureProtection": {
    "mode": "block",
    "blockedProcessNames": [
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
  },
  "signature": "DD0E03676F6583229966EB17379CC4A2FAF3A17B2F29C95C09D5B1AA4D0D4565"
}
```

---

## Installation & Uninstallation

### Setup Wizard (`ExamShell-Setup.exe`)
1. Run `ExamShell-Setup.exe` with Administrator privileges.
2. The wizard automatically:
   - Registers the Interception keyboard filter driver.
   - Verifies / silently installs Microsoft Edge WebView2 Evergreen runtime.
   - Deploys self-contained application binaries to `C:\Program Files\ExamShell\`.
   - Creates the `ExamShell.lnk` desktop shortcut.
   - Prompts for a computer restart to engage kernel driver filtering.

### Uninstallation
To completely remove ExamShell, unregister the kernel filter driver, and delete shortcuts:
- **GUI Uninstaller**: Run `ExamShell-Setup.exe --uninstall` (or `/uninstall`).
- **Scripted Uninstallation**: Right-click `C:\Program Files\ExamShell\Uninstall.bat` and select **Run as administrator**.

---

## Building from Source

```powershell
# 1. Compile solution in Release mode
dotnet build ExamShell.sln -c Release

# 2. Run test suite (40 unit tests)
dotnet test

# 3. Build standalone distribution bundle and single-file setup installer
powershell -ExecutionPolicy Bypass -File .\build_dist.ps1
```

The build script outputs:
- `dist/ExamShell-Setup.exe`: Standalone single-file setup installer.
- `dist/ExamShell-Release/`: Standalone application directory with executables, native drivers, signed configuration, and launcher scripts (`Run-ExamShell.bat`, `Run-DevMode.bat`, `Run-VmMode.bat`, `Uninstall.bat`).

---

## License

This project is licensed under the MIT License.
