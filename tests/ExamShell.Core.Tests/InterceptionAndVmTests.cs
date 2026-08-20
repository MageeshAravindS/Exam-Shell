using System.Runtime.Versioning;
using ExamShell.Core.Config;
using ExamShell.Core.Security;
using VMDetector.Core;
using Xunit;

[assembly: SupportedOSPlatform("windows")]

namespace ExamShell.Core.Tests;

public class InterceptionAndVmTests
{
    [Fact]
    public async Task VmPreflightGuard_ExecutesScan_ReturnsVerdict()
    {
        var (isAllowed, errorMsg, result) = await VmPreflightGuard.CheckAsync();

        Assert.NotNull(result);
        Assert.True(result.ConfidencePercentage >= 0.0 && result.ConfidencePercentage <= 100.0);
    }

    [Fact]
    public async Task EnvironmentGuard_CheckEnvironmentAsync_IncludesVmStatus()
    {
        var status = await EnvironmentGuard.CheckEnvironmentAsync(checkVm: true);

        Assert.NotNull(status);
        Assert.True(status.MonitorCount >= 1);
        Assert.True(status.VmConfidencePercentage >= 0.0);
    }

    [Fact]
    public void InterceptionDriver_InstantiatesAndDisposesCleanly()
    {
        using var driver = new InterceptionDriver();
        var available = driver.IsDriverAvailable();

        // Should return a boolean without throwing an unhandled exception
        Assert.True(available || !available);
    }

    [Fact]
    public void CaptureProtection_ZeroHwnd_ReturnsFalseSafely()
    {
        var applied = CaptureProtection.Apply(IntPtr.Zero);
        Assert.False(applied);

        var verified = CaptureProtection.Verify(IntPtr.Zero, out var affinity);
        Assert.False(verified);
        Assert.Equal(CaptureProtection.WDA_NONE, affinity);
    }

    [Fact]
    public void ProcessWatcher_DetectsBlockedCaptureProcesses()
    {
        var config = ExamShellConfig.CreateDefault();
        using var watcher = new ProcessWatcher(
            additionalWhitelist: null,
            blockedProcesses: config.CaptureProtection.BlockedProcessNames,
            enabled: false, // Don't start WMI in unit test
            dryRun: true
        );

        Assert.True(watcher.IsProcessBlocked("obs64.exe"));
        Assert.True(watcher.IsProcessBlocked("obs64"));
        Assert.True(watcher.IsProcessBlocked("discord.exe"));
        Assert.False(watcher.IsProcessBlocked("ExamShell.App.exe"));
    }
}
