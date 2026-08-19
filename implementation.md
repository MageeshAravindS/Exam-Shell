# ExamShell — Implementation Plan

## 0. Project Summary

A Windows custom shell replacement for a locked-down exam environment. Built on .NET 8 / WPF, it hosts a WebView2 browser restricted to a single exam portal domain (plus the domains required for Google OAuth), blocks all standard escape vectors (Alt+Tab, Task Manager, Run dialog, second monitors, USB storage, screenshot/clipboard exfiltration), and exposes a CLI for configuration and a gated "debug mode" that whitelists specific auxiliary apps (e.g. VS Code, Calculator) by verified path + hash.

**Target OS:** Windows 10/11, exam-dedicated local account (`examuser`), not the primary user account.

**Non-goals:** cross-platform support, browser feature completeness, general-purpose kiosk (this is exam-specific).

---

## 1. Repository Layout

```
ExamShell.sln
├─ src/
│  ├─ ExamShell.App/            # WPF shell host + WebView2 UI
│  ├─ ExamShell.Core/           # Security services, config, process control (class library)
│  ├─ ExamShell.Cli/            # System.CommandLine-based CLI
│  ├─ ExamShell.Watchdog/       # Windows Service (SYSTEM) — shell supervisor
│  └─ ExamShell.Installer/      # WiX/MSIX packaging, registry + GPO setup
├─ tests/
│  ├─ ExamShell.Core.Tests/
│  └─ ExamShell.Cli.Tests/
├─ docs/
│  ├─ architecture.md
│  ├─ config-schema.md
│  └─ threat-model.md
└─ implementation.md            # this file
```

---

## 2. Milestones (build in this order — later milestones depend on earlier ones being test-verified)

### M1 — Shell Registration & Watchdog
Get OS-level shell replacement working and *reversible* before writing any UI code.

- [ ] Create `ExamShell.Watchdog` as a Windows Service running as `LocalSystem`.
- [ ] Watchdog responsibilities:
  - On install: back up current `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` value for the target account.
  - Set shell registry value (or configure Assigned Access/kiosk mode — see note below) to point to `ExamShell.App.exe`.
  - Monitor `ExamShell.App.exe`; relaunch within 2s if it exits unexpectedly (fail-closed).
  - On signed uninstall command only: restore original shell value and stop supervising.
- [ ] **Prefer Windows Assigned Access (kiosk mode) via MDM/Local Group Policy** over raw `Winlogon\Shell` edits where possible — it's the supported mechanism and degrades more safely on crash. Document both paths in `docs/architecture.md`; implement raw registry method as fallback for environments without MDM.
- [ ] Write install/uninstall integration test: install → reboot (or simulate logon) → confirm shell launches → uninstall → confirm original shell restored.

**Exit criteria:** Can install/uninstall on a test VM without bricking the account; watchdog survives `taskkill /f` on the shell process.

### M2 — WPF Shell Host (no security yet)
- [ ] `ExamShell.App`: borderless, topmost, `WindowState=Maximized`, `WindowStyle=None`, `ResizeMode=NoResize`, single instance enforced via named mutex.
- [ ] Embed `Microsoft.Web.WebView2.Wpf.WebView2` control filling the window.
- [ ] Load primary URL from config (default `https://ps.bitsathy.ac.in`).
- [ ] Basic exit path for dev builds only (removed/gated in release config).

**Exit criteria:** App launches full-screen and loads the target site with no lockdown yet — used to validate WebView2 + OAuth flow works at all before adding restrictions.

### M3 — WebView2 Lockdown
- [ ] Disable dev tools, context menus, accelerator keys, zoom, status bar:
  ```csharp
  settings.AreDevToolsEnabled = false;
  settings.AreDefaultContextMenusEnabled = false;
  settings.AreBrowserAcceleratorKeysEnabled = false;
  settings.IsStatusBarEnabled = false;
  settings.IsZoomControlEnabled = false;
  settings.IsPinchZoomEnabled = false;
  ```
- [ ] Implement `DomainAllowList` (see §5 schema) checked in:
  - `NavigationStarting` (top-level navigation)
  - `WebResourceRequested` (subresources — scripts, XHR/fetch, images) to prevent exfiltration via allowed page loading arbitrary remote content
- [ ] Implement `NewWindowRequested` handler: allow only Google OAuth popup pattern (open in constrained child `WebView2` with same allow-list applied), cancel everything else.
- [ ] Persist WebView2 user-data folder per exam session (`%LOCALAPPDATA%\ExamShell\Sessions\{sessionId}`); wipe on shell exit if `wipeProfileOnExit=true`.
- [ ] Validate the real Google OAuth redirect chain against `ps.bitsathy.ac.in` login (this needs live testing — capture actual domains hit, e.g. `accounts.google.com`, `*.gstatic.com`, `*.googleusercontent.com`, `apis.google.com`) and finalize the allow-list.
- [ ] Intercept `Ctrl+P` (print) and clipboard bridging at the hook layer (WebView2 settings alone don't fully cover this — ties into M4).

**Exit criteria:** Only the exam portal + Google auth domains load; any other navigation attempt (typed URL, redirect, injected link) is blocked and logged; login flow completes end-to-end.

### M4 — Security Monitor (OS-level lockdown)
- [ ] Low-level keyboard hook (`SetWindowsHookEx WH_KEYBOARD_LL`) blocking: Alt+Tab, Win key (both), Alt+F4, Ctrl+Esc, Ctrl+Shift+Esc, Ctrl+P.
- [ ] Foreground-window enforcement via `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)`: if any non-whitelisted window gains focus, immediately re-activate the shell window and log the event.
- [ ] Process watcher (WMI `Win32_ProcessStartTrace` or ETW) — any process not in the current allow-list is terminated within milliseconds of creation; log PID, name, path, timestamp.
- [ ] Display enumeration at startup — refuse to proceed if `>1` monitor connected, unless `singleMonitorOnly=false` in config.
- [ ] Detect active RDP session (`WTSQuerySessionInformation`) and known remote-access tool processes (TeamViewer, AnyDesk, Chrome Remote Desktop host, etc.) — block shell startup if detected.
- [ ] Optional USB mass-storage block: toggle `HKLM\...\Services\USBSTOR Start=4` on entry, restore on exit — gated by config flag, not on by default.
- [ ] Document that `Ctrl+Alt+Del` cannot be intercepted using a thrid party driver which the installer of this app will be bundled to install the driver and the shell would communicate with the driver to block ctrl+alt+del or any other system level.
- [ ] All blocked actions and detected violations write to a structured local log (see §7); no silent failures.

**Exit criteria:** On a clean test VM logged in as `examuser`, none of the standard escape vectors work; every attempt is logged with timestamp + type.

### M5 — Config System + CLI
- [ ] Define config schema (§5) and loader with signature verification (HMAC-SHA256 or Authenticode) — config file must not be hand-editable by the exam-session user.
- [ ] `ExamShell.Cli` using `System.CommandLine`:
  ```
  examshell config set --allowed-url <url>
  examshell config set --debug-apps "vscode,calc"
  examshell profile export --out <file> --sign
  examshell profile apply <file> --verify-signature
  examshell status
  examshell logs tail
  examshell logs export --out <file>
  ```
- [ ] CLI runs only from an **unlocked admin session**, never from within the locked exam session.
- [ ] Config changes require re-signing; shell refuses to start on signature mismatch (fail closed, log reason).

**Exit criteria:** Config can be authored, signed, and applied via CLI; tampering with the JSON file directly (without re-signing) causes shell startup to refuse and log the reason.

### M6 — Debug Mode (whitelisted auxiliary apps)
- [ ] `debugMode` flag settable only via CLI on an admin session (never toggleable from inside the locked shell).
- [ ] When active: small launcher panel listing entries from `debugAllowedApps` only.
- [ ] Each launch:
  - Verify file path matches config entry.
  - Verify SHA-256 hash of the binary matches config entry (prevents renamed/swapped executables).
  - Launch via `Process.Start`, assigned to a Job Object so child processes are tracked and killed with the parent.
  - No elevation — launched at same integrity level as the shell.
- [ ] UI badge: "DEBUG MODE — NOT FOR LIVE EXAMS", persistent and high-contrast.
- [ ] Loud log entry (separate log channel) whenever debug mode is active at shell startup.

**Exit criteria:** Only hash-verified, path-verified apps in the whitelist can launch; badge is unmissable; debug-mode state is fully auditable from logs.

### M7 — Session Lifecycle & Packaging
- [ ] Startup sequence: verify config signature → check monitor count / RDP / policy state → launch WebView2 → navigate to primary URL.
- [ ] Exam-submission detection: JS bridge (`window.chrome.webview.postMessage`) the exam site can call, or URL-pattern match on submission/confirmation page.
- [ ] On confirmed submission: controlled logout, then shell exit sequence.
- [ ] On exit: wipe WebView2 profile (if configured), release all hooks, restore any registry/GPO values touched at startup, hand control back to watchdog → return to normal shell or log off.
- [ ] `ExamShell.Installer` (WiX or MSIX): installs app + watchdog service + GPO templates, provisions `examuser` local account, sets up shell registration per M1.

**Exit criteria:** Full cycle — install → login as examuser → shell launches → exam completed → clean logout → uninstall restores machine to original state — verified on a clean test VM.

---

## 3. Threat Model Summary (full detail in `docs/threat-model.md`)

| Vector | Mitigation | Milestone |
|---|---|---|
| Alt+Tab / Win / Alt+F4 / Ctrl+Esc | Low-level keyboard hook | M4 |
| Ctrl+Alt+Del | Local Group Policy (not interceptable in user mode) | M4 (installer-applied) |
| Task Manager / Run / Control Panel | GPO: `DisableTaskMgr`, `NoRun`, `NoControlPanel` | M4/M7 |
| Second monitor | Startup display enumeration, refuse to proceed | M4 |
| USB storage | Registry toggle, restored on exit | M4 |
| Unauthorized process spawn | WMI/ETW process watcher, kill on detection | M4 |
| Remote desktop / screen share tools | RDP session + known-process detection | M4 |
| Arbitrary navigation / exfiltration via page content | Domain allow-list on navigation + subresource requests | M3 |
| Popup abuse | `NewWindowRequested` gated to OAuth pattern only | M3 |
| Config tampering | Signature verification, fail closed | M5 |
| Debug-mode abuse as escape hatch | Admin-only toggle, hash+path verified launches, visible badge, loud logging | M6 |
| Shell crash → exposed desktop | Watchdog fail-closed relaunch | M1 |

---

## 4. Non-Functional Requirements

- Fail **closed** on any uncertainty (missing config, unverifiable signature, unexpected process, ambiguous network state) — never fall back to an open/unlocked state silently.
- All security-relevant events logged locally with timestamp, category, and detail; logs exportable via CLI for post-exam audit.
- No component requires the exam-session user account to have local admin rights.
- Every reversible system change (registry, GPO, services) made by the installer/watchdog must have a corresponding, tested rollback path.

---

## 5. Config Schema (`ExamShellConfig.json`)

```json
{
  "schemaVersion": 1,
  "primaryUrl": "https://ps.bitsathy.ac.in",
  "allowedAuthDomains": [
    "accounts.google.com",
    "accounts.youtube.com",
    "*.gstatic.com",
    "*.googleusercontent.com",
    "apis.google.com",
    "content.googleapis.com"
  ],
  "debugMode": false,
  "debugAllowedApps": [
    {
      "name": "VS Code",
      "path": "C:\\Program Files\\Microsoft VS Code\\Code.exe",
      "sha256": "REPLACE_WITH_ACTUAL_HASH"
    },
    {
      "name": "Calculator",
      "path": "C:\\Windows\\System32\\calc.exe",
      "sha256": "REPLACE_WITH_ACTUAL_HASH"
    }
  ],
  "hotkeysBlocked": ["Alt+Tab", "Win", "Alt+F4", "Ctrl+Esc", "Ctrl+Shift+Esc", "Ctrl+P"],
  "singleMonitorOnly": true,
  "blockUsbStorage": false,
  "wipeProfileOnExit": true,
  "signature": "REPLACE_WITH_HMAC_OR_AUTHENTICODE_SIGNATURE"
}
```

---

## 6. Key Dependencies

- .NET 8 (WPF)
- `Microsoft.Web.WebView2` (WPF control + runtime)
- `System.CommandLine`
- `System.Management` (WMI) or ETW (`Microsoft.Diagnostics.Tracing.TraceEvent`) for process watching
- WiX Toolset or MSIX packaging tools
- Windows Service base (`Microsoft.Extensions.Hosting.WindowsServices`) for the watchdog

---

## 7. Logging

- Structured local log (JSON lines), rotated daily, stored under `%ProgramData%\ExamShell\Logs\`.
- Categories: `Navigation`, `HookBlock`, `ProcessKill`, `FocusEnforcement`, `ConfigLoad`, `DebugMode`, `Lifecycle`.
- CLI command `examshell logs export --out <file>` bundles logs for a given session for post-exam review.

---

## 8. Open Items Requiring Live Testing (cannot be finalized on paper)

1. Exact Google OAuth redirect domain set for `ps.bitsathy.ac.in`'s login flow — must be captured from a real login attempt and may need adjustment.
2. Whether `ps.bitsathy.ac.in` requires any additional domains for static assets (CDN, fonts) that would otherwise be blocked by the subresource filter.
3. Behavior of Assigned Access kiosk mode vs. raw `Winlogon\Shell` swap on the specific Windows build/edition being deployed to — confirm which is available (Assigned Access requires Pro/Enterprise/Education).
4. Confirm whether the exam portal has a JS hook point for submission detection, or whether URL-pattern matching is the only option.
