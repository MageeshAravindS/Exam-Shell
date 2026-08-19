# ExamShell Architecture

## 1. High-Level Architecture

ExamShell is a hardened Windows shell environment for proctored examinations. Built on .NET 8 / WPF and WebView2, it replaces standard Windows shell interaction (`explorer.exe`) with a sandboxed exam interface.

```
+-------------------------------------------------------------------------+
|                       Windows Operating System                          |
+-------------------------------------------------------------------------+
       |                                              |
       | Runs as LocalSystem                          | Shell Replacement / User Session
       v                                              v
+-----------------------------+          +--------------------------------+
|    ExamShell.Watchdog       |          |         ExamShell.App          |
|  - Winlogon Shell Supervisor| <======> |  - WPF Borderless Host         |
|  - Fail-closed Relaunch     | (Mutex/  |  - WebView2 Engine             |
|  - Clean Rollback Engine    |  Proc)   |  - M3 Subresource/URL Filter   |
+-----------------------------+          |  - M4 Low-Level Keyboard Hook  |
                                         |  - M4 Foreground Window Lock   |
                                         |  - M4 WMI Process Watcher      |
                                         |  - M6 Job Object Sandbox       |
                                         |  - M7 JS Submission Bridge     |
                                         +--------------------------------+
                                                         |
                                                         v
                                         +--------------------------------+
                                         |     Whitelisted Aux Apps       |
                                         |  (VS Code, Calc in Job Object) |
                                         +--------------------------------+
```

---

## 2. Component Breakdown

### `ExamShell.Core`
Class library providing the shared security backbone:
- **`ConfigService`**: HMAC-SHA256 signing, canonical JSON hashing, and tamper detection.
- **`DomainMatcher`**: Exact and wildcard URI/subdomain allowlisting.
- **`LowLevelKeyboardHook`**: `WH_KEYBOARD_LL` hook capturing and suppressing OS hotkeys (`Alt+Tab`, `Win`, `Alt+F4`, `Ctrl+Esc`, `Ctrl+Shift+Esc`, `Ctrl+P`).
- **`ForegroundWindowLock`**: `EVENT_SYSTEM_FOREGROUND` event hook ensuring `ExamShell` retains top-level activation.
- **`ProcessWatcher`**: WMI `Win32_ProcessStartTrace` listener terminating non-whitelisted processes.
- **`JobObjectManager` & `DebugAppLauncher`**: Win32 Job Object sandbox with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and SHA-256 binary validation.
- **`EnvironmentGuard`**: Screen metric verification (`SM_CMONITORS`), RDP session check (`SM_REMOTESESSION`), remote software scanning, and USB storage registry control (`USBSTOR\Start`).
- **`ShellLogger`**: Structured JSON Lines logging categorized into `%ProgramData%\ExamShell\Logs\`.

### `ExamShell.App`
WPF shell application:
- Fullscreen, topmost, borderless window (`WindowStyle=None`, `WindowState=Maximized`, `ResizeMode=NoResize`).
- Enforces single-instance execution via `Global\ExamShell_Primary_Mutex`.
- Hardened `WebView2` browser instance with subresource filtering (`*`), blocking unauthorized XHR, scripts, and frames with HTTP 403.
- Constrained popup window (`OAuthPopupWindow`) for Google OAuth authentication.
- Exam submission detection via `window.chrome.webview.postMessage` bridge.

### `ExamShell.Watchdog`
Windows Service running under `LocalSystem`:
- Supervises `ExamShell.App.exe` and relaunches within 2s on unexpected termination (fail-closed).
- Provides shell registry swap backup (`HKLM\...\Winlogon\Shell`) and safe restore handlers.

### `ExamShell.Cli`
Admin command-line utility for managing profiles, signing configuration files, checking system status, and tailing/exporting session audit logs.

---

## 3. Shell Registration Strategies

1. **Windows Assigned Access (Kiosk Mode)**:
   - Configured via Local Group Policy / MDM on Windows Pro/Enterprise/Education.
   - Restricts shell access to the designated `examuser` account natively.

2. **Winlogon Shell Replacement (Fallback)**:
   - Sets `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` to point to `ExamShell.App.exe`.
   - Backs up existing shell to `ExamShell_Backup_OriginalShell` for atomic rollback.
