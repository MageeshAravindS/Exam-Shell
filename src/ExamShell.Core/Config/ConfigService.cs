using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ExamShell.Core.Config;

public class ConfigService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    /// <summary>
    /// Computes the SHA-256 hash of a local binary/file in hex format.
    /// </summary>
    public static string ComputeFileSha256(string filePath)
    {
        if (!File.Exists(filePath))
        {
            return string.Empty;
        }

        using var sha256 = SHA256.Create();
        using var stream = File.OpenRead(filePath);
        var hash = sha256.ComputeHash(stream);
        return Convert.ToHexString(hash);
    }

    /// <summary>
    /// Computes the canonical JSON representation of the config (excluding signature)
    /// to ensure deterministic hash generation.
    /// </summary>
    public static string GetCanonicalPayload(ExamShellConfig config)
    {
        var normalized = new
        {
            config.SchemaVersion,
            config.PrimaryUrl,
            AllowedAuthDomains = config.AllowedAuthDomains.OrderBy(x => x).ToList(),
            config.DebugMode,
            DebugAllowedApps = config.DebugAllowedApps.OrderBy(x => x.Name).Select(a => new
            {
                a.Name,
                a.Path,
                Sha256 = a.Sha256.ToUpperInvariant()
            }).ToList(),
            HotkeysBlocked = config.HotkeysBlocked.OrderBy(x => x).ToList(),
            config.SingleMonitorOnly,
            config.BlockUsbStorage,
            config.WipeProfileOnExit
        };

        return JsonSerializer.Serialize(normalized);
    }

    /// <summary>
    /// Signs the configuration using HMAC-SHA256 and sets the Signature property.
    /// </summary>
    public static void SignConfig(ExamShellConfig config, byte[] secretKey)
    {
        config.Signature = string.Empty;
        var canonical = GetCanonicalPayload(config);
        using var hmac = new HMACSHA256(secretKey);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
        config.Signature = Convert.ToHexString(hash);
    }

    /// <summary>
    /// Verifies the HMAC-SHA256 signature against the canonical content of the config.
    /// </summary>
    public static bool VerifyConfig(ExamShellConfig config, byte[] secretKey)
    {
        if (string.IsNullOrWhiteSpace(config.Signature))
        {
            return false;
        }

        var canonical = GetCanonicalPayload(config);
        using var hmac = new HMACSHA256(secretKey);
        var expectedHash = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
        var expectedSignature = Convert.ToHexString(expectedHash);

        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(config.Signature.ToUpperInvariant()),
            Encoding.UTF8.GetBytes(expectedSignature.ToUpperInvariant())
        );
    }

    /// <summary>
    /// Serializes configuration to JSON string.
    /// </summary>
    public static string Serialize(ExamShellConfig config)
    {
        return JsonSerializer.Serialize(config, JsonOptions);
    }

    /// <summary>
    /// Deserializes configuration from JSON string.
    /// </summary>
    public static ExamShellConfig? Deserialize(string json)
    {
        return JsonSerializer.Deserialize<ExamShellConfig>(json, JsonOptions);
    }

    /// <summary>
    /// Loads configuration from file and verifies HMAC signature.
    /// </summary>
    public static (bool Success, ExamShellConfig? Config, string Error) LoadAndVerify(string filePath, byte[] secretKey)
    {
        if (!File.Exists(filePath))
        {
            return (false, null, $"Config file not found: {filePath}");
        }

        try
        {
            var json = File.ReadAllText(filePath);
            var config = Deserialize(json);
            if (config == null)
            {
                return (false, null, "Failed to parse config JSON.");
            }

            if (!VerifyConfig(config, secretKey))
            {
                return (false, config, "Config signature verification failed (tampering detected or invalid key).");
            }

            return (true, config, string.Empty);
        }
        catch (Exception ex)
        {
            return (false, null, $"Error reading config: {ex.Message}");
        }
    }

    /// <summary>
    /// Saves and signs configuration to file.
    /// </summary>
    public static void SaveAndSign(ExamShellConfig config, string filePath, byte[] secretKey)
    {
        SignConfig(config, secretKey);
        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(filePath, Serialize(config));
    }
}
