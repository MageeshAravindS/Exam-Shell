using System.Security.Cryptography;
using System.Text;

namespace ExamShell.Core.Security;

/// <summary>
/// Implements RFC 6238 Time-Based One-Time Password (TOTP) algorithm
/// compatible with Google Authenticator, Microsoft Authenticator, and standard TOTP apps.
/// </summary>
public static class TotpAuthenticator
{
    private static readonly DateTime UnixEpoch = new(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>
    /// Validates an input OTP against the secret key with clock drift tolerance.
    /// </summary>
    /// <param name="base32Secret">Base32-encoded shared secret</param>
    /// <param name="inputCode">6-digit user input code</param>
    /// <param name="timeStepSeconds">Time step in seconds (default 30)</param>
    /// <param name="allowedDriftSteps">Number of steps forward/backward to accept (default 1 = ±30s)</param>
    /// <returns>True if the OTP is valid within the time window</returns>
    public static bool ValidateCode(string base32Secret, string? inputCode, int timeStepSeconds = 30, int allowedDriftSteps = 1)
    {
        if (string.IsNullOrWhiteSpace(base32Secret) || string.IsNullOrWhiteSpace(inputCode))
            return false;

        var cleanCode = inputCode.Trim().Replace(" ", "").Replace("-", "");
        if (cleanCode.Length != 6 || !cleanCode.All(char.IsDigit))
            return false;

        byte[] secretBytes;
        try
        {
            secretBytes = Base32Decode(base32Secret);
        }
        catch
        {
            return false;
        }

        var currentStep = GetCurrentTimeStep(timeStepSeconds);

        for (int drift = -allowedDriftSteps; drift <= allowedDriftSteps; drift++)
        {
            var expectedCode = ComputeTotp(secretBytes, currentStep + drift);
            if (expectedCode.Equals(cleanCode, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Generates the current 6-digit TOTP code for the given secret and timestamp (useful for tests/invigilator tools).
    /// </summary>
    public static string GenerateCode(string base32Secret, DateTime? utcTime = null, int timeStepSeconds = 30)
    {
        var secretBytes = Base32Decode(base32Secret);
        var time = utcTime ?? DateTime.UtcNow;
        var step = (long)(time - UnixEpoch).TotalSeconds / timeStepSeconds;
        return ComputeTotp(secretBytes, step);
    }

    /// <summary>
    /// Generates standard otpauth:// URL for scanning in Google Authenticator.
    /// </summary>
    public static string GenerateProvisioningUri(string base32Secret, string account = "Invigilator", string issuer = "ExamShell")
    {
        var cleanSecret = base32Secret.Trim().Replace(" ", "").ToUpperInvariant();
        return $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={cleanSecret}&issuer={Uri.EscapeDataString(issuer)}&digits=6&period=30";
    }

    private static long GetCurrentTimeStep(int timeStepSeconds)
    {
        var seconds = (long)(DateTime.UtcNow - UnixEpoch).TotalSeconds;
        return seconds / timeStepSeconds;
    }

    private static string ComputeTotp(byte[] key, long timeStep)
    {
        var timeBytes = BitConverter.GetBytes(timeStep);
        if (BitConverter.IsLittleEndian)
        {
            Array.Reverse(timeBytes);
        }

        using var hmac = new HMACSHA1(key);
        var hash = hmac.ComputeHash(timeBytes);

        // RFC 4226 Dynamic Truncation
        var offset = hash[^1] & 0x0F;
        var binaryCode = ((hash[offset] & 0x7F) << 24)
                       | ((hash[offset + 1] & 0xFF) << 16)
                       | ((hash[offset + 2] & 0xFF) << 8)
                       | (hash[offset + 3] & 0xFF);

        var otp = binaryCode % 1_000_000;
        return otp.ToString("D6");
    }

    public static byte[] Base32Decode(string input)
    {
        if (string.IsNullOrEmpty(input))
            return Array.Empty<byte>();

        var cleanInput = input.Trim().TrimEnd('=').ToUpperInvariant().Replace(" ", "");
        var output = new List<byte>();

        int buffer = 0;
        int bitsLeft = 0;

        foreach (var c in cleanInput)
        {
            var val = Base32Alphabet.IndexOf(c);
            if (val < 0)
                throw new ArgumentException($"Invalid Base32 character: {c}", nameof(input));

            buffer = (buffer << 5) | val;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output.Add((byte)((buffer >> bitsLeft) & 0xFF));
            }
        }

        return output.ToArray();
    }

    public static string Base32Encode(byte[] data)
    {
        if (data == null || data.Length == 0)
            return string.Empty;

        var sb = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;

        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;

            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                sb.Append(Base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
            }
        }

        if (bitsLeft > 0)
        {
            sb.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        }

        return sb.ToString();
    }
}
