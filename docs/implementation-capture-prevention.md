# ExamShell — Addendum: Capture Prevention & Tamper Detection

Appends to `implementation.md` as **M4.5**, sitting between M4 (Security Monitor) and M5 (Config/CLI) — it depends on the shell window existing (M2) and the process-watcher plumbing (M4), and its findings should log through the same channel defined in §7 of the main plan.

---

## M4.5 — Capture Prevention & Tamper Detection

### Goal
Prevent the exam window's contents from being captured by screen-recording, screen-sharing, or remote-mirroring tools using supported OS APIs, and detect (log + respond to) known tampering vectors that fall short of driver-level interception.

### 1. Display-affinity capture exclusion

- [ ] In `ExamShell.App`, after the main window handle is created (`WindowInteropHelper`), call:
  ```csharp
  using System.Runtime.InteropServices;

  internal static class CaptureProtection
  {
      [DllImport("user32.dll", SetLastError = true)]
      private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

      [DllImport("user32.dll")]
      private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint pdwAffinity);

      private const uint WDA_NONE = 0x0;
      private const uint WDA_EXCLUDEFROMCAPTURE = 0x11; // Windows 10 2004+

      public static bool Apply(IntPtr hwnd)
      {
          var ok = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
          return ok;
      }

      public static bool Verify(IntPtr hwnd, out uint affinity)
      {
          GetWindowDisplayAffinity(hwnd, out affinity);
          return affinity == WDA_EXCLUDEFROMCAPTURE;
      }
  }
  ```
- [ ] Apply immediately in the window's `SourceInitialized` handler (before first paint), not `Loaded` — avoids a frame where the window is capturable.
- [ ] Re-apply on every `WM_DISPLAYCHANGE` / monitor hot-plug event — affinity has been observed to reset on some driver/compositor changes.
- [ ] Startup self-check: call `Verify()` after `Apply()`; if it returns `false`, treat as a capability failure (see §4 fail-closed policy) — this happens on Windows builds older than 2004 or certain virtualized GPU drivers.
- [ ] Apply the same affinity call to any secondary windows (OAuth popup `WebView2` child window from M3, debug-mode launcher panel from M6).
- [ ] Document known limitations in `docs/threat-model.md`:
  - Does not block a physical camera pointed at the screen.
  - Does not block capture tools that read the framebuffer beneath the DWM compositor (rare).
  - Some third-party/older capture tools may not honor the affinity flag — treat as deterrent, not guarantee.

**Exit criteria:** Window is verified black/excluded in OBS, Windows Game Bar (`Win+Alt+R` capture — note the hotkey itself should already be blocked by M4, but test the capture-exclusion independently), and a standard RDP session's remote view.

### 2. Known capture/remote-access tool detection

- [ ] Extend the M4 process watcher with a **denylist** (separate from the M4 general allow-list enforcement, since these can be legitimately installed but must not run during an exam session):
  ```json
  {
    "blockedProcessNames": [
      "obs64.exe", "obs32.exe",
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
  ```
  Store as a configurable, signed list under the existing config schema (`ExamShellConfig.json` → new `blockedProcessNames` array) so it's updatable without a rebuild — extend the CLI (`examshell config set --blocked-process <name>`) accordingly.
- [ ] On detection at shell startup: refuse to launch, log `TamperDetected` with process name + PID, show a blocking message to the invigilator/admin (not the student) if a management console exists, otherwise halt.
- [ ] On detection mid-session (via the same WMI/ETW watcher from M4): terminate the process (if permitted by the account's rights) and log; if termination fails (e.g. protected process), log and escalate — do not silently continue.
- [ ] Note explicitly in the design doc that this list is **not exhaustive** and is a defense-in-depth layer, not a primary control — the display-affinity exclusion (§1) is the primary control since it works regardless of which tool is used.

### 3. Windows built-in recording indicators (secondary signal)

- [ ] Poll for active Game Bar capture state and Windows' own "recording indicator" via `Windows.Graphics.Capture` API presence checks where feasible — this is best-effort since Windows doesn't expose a clean "is anything capturing this window" API; treat as a secondary/logging-only signal, not a blocking control.
- [ ] Log any detected active capture session timestamp alongside exam session ID for later correlation during academic-integrity review.

### 4. Fail-closed policy for this milestone specifically

- [ ] If `CaptureProtection.Apply()` fails or `Verify()` returns false at startup, the shell must **not** silently proceed. Configurable behavior (via signed config, default = block):
  - `block`: refuse to launch, show diagnostic code to admin.
  - `warnAndContinue`: proceed but flag the session log prominently as "capture-exclusion unverified" — only for environments knowingly running older Windows builds, must be an explicit opt-in in config, never default.
- [ ] Same policy applies if the process watcher itself fails to initialize (e.g. WMI service unavailable) — treat watcher failure as a tamper signal, not as "nothing detected."

### 5. Testing checklist

- [ ] Verify exclusion holds across: OBS (game capture + display capture modes), Windows Game Bar, Zoom/Teams screen share, a standard RDP viewer session.
- [ ] Verify re-application after unplugging/replugging a monitor.
- [ ] Verify denylist termination doesn't require elevation beyond what `examuser` already has (test as a genuinely non-admin account).
- [ ] Verify fail-closed path: simulate `SetWindowDisplayAffinity` failure (e.g. run on an unsupported OS build in a test VM) and confirm shell refuses to start per policy.

---

## Config schema addition

```json
{
  "captureProtection": {
    "mode": "block",
    "blockedProcessNames": [
      "obs64.exe", "obs32.exe", "camtasia.exe", "bandicam.exe",
      "teamviewer.exe", "anydesk.exe", "chromeremotedesktophost.exe",
      "zoom.exe", "msteams.exe", "discord.exe"
    ]
  }
}
```

## Log categories addition (extends §7 of main plan)

- `CaptureProtection` — affinity applied/verified/failed events.
- `TamperDetected` — denylisted process seen, pre- or mid-session.
