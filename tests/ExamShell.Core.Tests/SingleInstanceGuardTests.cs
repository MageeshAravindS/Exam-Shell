using ExamShell.Core.Security;
using Xunit;

namespace ExamShell.Core.Tests;

public class SingleInstanceGuardTests
{
    [Fact]
    public void FirstInstance_AcquiresMutex_SecondInstance_IsBlocked()
    {
        var testMutexId = $"ExamShell_UnitTest_Mutex_{Guid.NewGuid():N}";

        using var first = new SingleInstanceGuard(testMutexId);
        Assert.True(first.IsSingleInstance);

        using var second = new SingleInstanceGuard(testMutexId);
        Assert.False(second.IsSingleInstance);
    }
}
