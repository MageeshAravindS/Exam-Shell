using System.Text.Json.Serialization;

namespace ExamShell.Core.Config;

public class DebugAppEntry
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;
}

public class CaptureProtectionConfig
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "block"; // "block" or "warnAndContinue"

    [JsonPropertyName("blockedProcessNames")]
    public List<string> BlockedProcessNames { get; set; } = new()
    {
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
    };
}

public class ExamShellConfig
{
    [JsonPropertyName("schemaVersion")]
    public int SchemaVersion { get; set; } = 1;

    [JsonPropertyName("primaryUrl")]
    public string PrimaryUrl { get; set; } = "https://ps.bitsathy.ac.in";

    [JsonPropertyName("allowedAuthDomains")]
    public List<string> AllowedAuthDomains { get; set; } = new()
    {
        "accounts.google.com",
        "accounts.google.co.in",
        "accounts.youtube.com",
        "*.google.com",
        "*.google.co.in",
        "*.google.*",
        "*.googleapis.com",
        "*.gstatic.com",
        "*.googleusercontent.com",
        "*.boxicons.com",
        "*.cloudflareinsights.com",
        "*.g.doubleclick.net"
    };

    [JsonPropertyName("debugMode")]
    public bool DebugMode { get; set; } = false;

    [JsonPropertyName("debugAllowedApps")]
    public List<DebugAppEntry> DebugAllowedApps { get; set; } = new();

    [JsonPropertyName("hotkeysBlocked")]
    public List<string> HotkeysBlocked { get; set; } = new()
    {
        "Alt+Tab",
        "Win",
        "Alt+F4",
        "Ctrl+Esc",
        "Ctrl+Shift+Esc",
        "Ctrl+P"
    };

    [JsonPropertyName("captureProtection")]
    public CaptureProtectionConfig CaptureProtection { get; set; } = new();

    [JsonPropertyName("singleMonitorOnly")]
    public bool SingleMonitorOnly { get; set; } = true;

    [JsonPropertyName("blockUsbStorage")]
    public bool BlockUsbStorage { get; set; } = false;

    [JsonPropertyName("wipeProfileOnExit")]
    public bool WipeProfileOnExit { get; set; } = true;

    [JsonPropertyName("adminTotpSecret")]
    public string AdminTotpSecret { get; set; } = "JBSWY3DPEHPK3PXP";

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = string.Empty;

    public static ExamShellConfig CreateDefault()
    {
        return new ExamShellConfig
        {
            SchemaVersion = 1,
            PrimaryUrl = "https://ps.bitsathy.ac.in",
            AllowedAuthDomains = new List<string>
            {
                "accounts.google.com",
                "accounts.google.co.in",
                "accounts.youtube.com",
                "*.google.com",
                "*.google.co.in",
                "*.google.*",
                "*.googleapis.com",
                "*.gstatic.com",
                "*.googleusercontent.com",
                "*.boxicons.com",
                "*.cloudflareinsights.com",
                "*.g.doubleclick.net"
            },
            DebugMode = false,
            DebugAllowedApps = new List<DebugAppEntry>
            {
                new DebugAppEntry
                {
                    Name = "VS Code",
                    Path = @"C:\Program Files\Microsoft VS Code\Code.exe",
                    Sha256 = ""
                },
                new DebugAppEntry
                {
                    Name = "Calculator",
                    Path = @"C:\Windows\System32\calc.exe",
                    Sha256 = ""
                }
            },
            HotkeysBlocked = new List<string>
            {
                "Alt+Tab",
                "Win",
                "Alt+F4",
                "Ctrl+Esc",
                "Ctrl+Shift+Esc",
                "Ctrl+P"
            },
            CaptureProtection = new CaptureProtectionConfig(),
            SingleMonitorOnly = true,
            BlockUsbStorage = false,
            WipeProfileOnExit = true,
            Signature = string.Empty
        };
    }
}
