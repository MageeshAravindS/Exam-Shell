using System.Text;
using ExamShell.Core.Config;
using Xunit;

namespace ExamShell.Core.Tests;

public class ConfigServiceTests
{
    private readonly byte[] _testSecretKey = Encoding.UTF8.GetBytes("Test_ExamShell_Secret_Key_9876543210!");

    [Fact]
    public void SignConfig_GeneratesValidSignature()
    {
        var config = ExamShellConfig.CreateDefault();
        ConfigService.SignConfig(config, _testSecretKey);

        Assert.False(string.IsNullOrWhiteSpace(config.Signature));
        var isValid = ConfigService.VerifyConfig(config, _testSecretKey);
        Assert.True(isValid);
    }

    [Fact]
    public void VerifyConfig_Fails_WhenContentIsTampered()
    {
        var config = ExamShellConfig.CreateDefault();
        ConfigService.SignConfig(config, _testSecretKey);

        // Tamper with primaryUrl
        config.PrimaryUrl = "https://unauthorized-evil-site.com";

        var isValid = ConfigService.VerifyConfig(config, _testSecretKey);
        Assert.False(isValid);
    }

    [Fact]
    public void VerifyConfig_Fails_WhenDebugModeIsTampered()
    {
        var config = ExamShellConfig.CreateDefault();
        config.DebugMode = false;
        ConfigService.SignConfig(config, _testSecretKey);

        // Unauthorized toggle of debugMode
        config.DebugMode = true;

        var isValid = ConfigService.VerifyConfig(config, _testSecretKey);
        Assert.False(isValid);
    }

    [Fact]
    public void VerifyConfig_Fails_WhenKeyDiffers()
    {
        var config = ExamShellConfig.CreateDefault();
        ConfigService.SignConfig(config, _testSecretKey);

        var differentKey = Encoding.UTF8.GetBytes("Another_Different_Key_99999999999!");
        var isValid = ConfigService.VerifyConfig(config, differentKey);
        Assert.False(isValid);
    }

    [Fact]
    public void SaveAndLoad_Roundtrip_Succeeds()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"examshell_test_{Guid.NewGuid():N}.json");
        try
        {
            var config = ExamShellConfig.CreateDefault();
            config.PrimaryUrl = "https://ps.bitsathy.ac.in";
            ConfigService.SaveAndSign(config, tempFile, _testSecretKey);

            var (success, loadedConfig, error) = ConfigService.LoadAndVerify(tempFile, _testSecretKey);

            Assert.True(success, $"Failed to load config: {error}");
            Assert.NotNull(loadedConfig);
            Assert.Equal("https://ps.bitsathy.ac.in", loadedConfig.PrimaryUrl);
            Assert.NotEmpty(loadedConfig.AllowedAuthDomains);
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }
}
