using System.Runtime.Versioning;
using ExamShell.Core.Security;
using Xunit;

[assembly: SupportedOSPlatform("windows")]

namespace ExamShell.Core.Tests;

public class SecurityMonitorTests
{
    [Fact]
    public void ProcessWatcher_CorrectlyIdentifiesWhitelistedProcesses()
    {
        var watcher = new ProcessWatcher(new[] { "calc", "custom_tool" }, enabled: false, dryRun: true);

        Assert.True(watcher.IsProcessWhitelisted("ExamShell.App.exe"));
        Assert.True(watcher.IsProcessWhitelisted("msedgewebview2"));
        Assert.True(watcher.IsProcessWhitelisted("explorer.exe"));
        Assert.True(watcher.IsProcessWhitelisted("calc.exe"));
        Assert.True(watcher.IsProcessWhitelisted("custom_tool"));

        Assert.False(watcher.IsProcessWhitelisted("cheat_engine.exe"));
        Assert.False(watcher.IsProcessWhitelisted("discord.exe"));
        Assert.False(watcher.IsProcessWhitelisted("unauthorized_browser.exe"));
    }

    [Fact]
    public void EnvironmentGuard_CheckEnvironment_ReturnsStatus()
    {
        var status = EnvironmentGuard.CheckEnvironment();

        Assert.True(status.MonitorCount >= 1);
        Assert.NotNull(status.DetectedRemoteTools);
    }
}
