using ExamShell.Core.Security;
using Xunit;

namespace ExamShell.Core.Tests;

public class TotpTests
{
    private const string Secret = "JBSWY3DPEHPK3PXP"; // "Hello!\xDE\xAD\xBE\xEF" in base32

    [Fact]
    public void Base32_Roundtrip_WorksCorrectly()
    {
        var original = new byte[] { 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0xDE, 0xAD, 0xBE, 0xEF };
        var encoded = TotpAuthenticator.Base32Encode(original);
        var decoded = TotpAuthenticator.Base32Decode(encoded);

        Assert.Equal(original, decoded);
    }

    [Fact]
    public void GenerateCode_Returns6DigitCode()
    {
        var code = TotpAuthenticator.GenerateCode(Secret);
        Assert.NotNull(code);
        Assert.Equal(6, code.Length);
        Assert.True(code.All(char.IsDigit));
    }

    [Fact]
    public void ValidateCode_AcceptsCurrentCode()
    {
        var currentCode = TotpAuthenticator.GenerateCode(Secret);
        var isValid = TotpAuthenticator.ValidateCode(Secret, currentCode);

        Assert.True(isValid);
    }

    [Fact]
    public void ValidateCode_RejectsInvalidOrGarbageCode()
    {
        Assert.False(TotpAuthenticator.ValidateCode(Secret, "000000"));
        Assert.False(TotpAuthenticator.ValidateCode(Secret, "12345"));
        Assert.False(TotpAuthenticator.ValidateCode(Secret, "abcdef"));
        Assert.False(TotpAuthenticator.ValidateCode(Secret, ""));
        Assert.False(TotpAuthenticator.ValidateCode(Secret, null));
    }

    [Fact]
    public void ValidateCode_AcceptsCodeWithSpacesOrDashes()
    {
        var code = TotpAuthenticator.GenerateCode(Secret);
        var formatted = $"{code.Substring(0, 3)} {code.Substring(3, 3)}";

        Assert.True(TotpAuthenticator.ValidateCode(Secret, formatted));
    }

    [Fact]
    public void GenerateProvisioningUri_FormatsGoogleAuthenticatorUrl()
    {
        var uri = TotpAuthenticator.GenerateProvisioningUri(Secret, "Invigilator", "ExamShell");

        Assert.StartsWith("otpauth://totp/ExamShell:Invigilator", uri);
        Assert.Contains("secret=JBSWY3DPEHPK3PXP", uri);
        Assert.Contains("issuer=ExamShell", uri);
    }
}
