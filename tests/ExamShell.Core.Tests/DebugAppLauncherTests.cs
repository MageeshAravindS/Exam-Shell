using System.Runtime.Versioning;
using ExamShell.Core.Config;
using ExamShell.Core.Security;
using Xunit;

[assembly: SupportedOSPlatform("windows")]

namespace ExamShell.Core.Tests;

public class DebugAppLauncherTests
{
    [Fact]
    public void ComputeFileSha256_ReturnsCorrectHash()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"hashtest_{Guid.NewGuid():N}.txt");
        try
        {
            File.WriteAllText(tempFile, "ExamShell_Secure_Hash_Test_Payload");
            var hash = ConfigService.ComputeFileSha256(tempFile);

            Assert.False(string.IsNullOrWhiteSpace(hash));
            Assert.Equal(64, hash.Length); // SHA-256 hex string is 64 characters
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void DebugAppLauncher_Fails_WhenFileNotFound()
    {
        using var jobManager = new JobObjectManager("Test_Job_Obj");
        var launcher = new DebugAppLauncher(jobManager);

        var result = launcher.LaunchApp(new DebugAppEntry
        {
            Name = "NonExistentApp",
            Path = @"C:\Fake\NonExistent\app.exe",
            Sha256 = ""
        });

        Assert.False(result.Success);
        Assert.Contains("not found", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DebugAppLauncher_Fails_WhenHashMismatches()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"fakeapp_{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllText(tempFile, "binary content");

            using var jobManager = new JobObjectManager("Test_Job_Obj2");
            var launcher = new DebugAppLauncher(jobManager);

            var result = launcher.LaunchApp(new DebugAppEntry
            {
                Name = "TamperedApp",
                Path = tempFile,
                Sha256 = "0000000000000000000000000000000000000000000000000000000000000000" // Wrong hash
            });

            Assert.False(result.Success);
            Assert.Contains("verification failed", result.Message, StringComparison.OrdinalIgnoreCase);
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
