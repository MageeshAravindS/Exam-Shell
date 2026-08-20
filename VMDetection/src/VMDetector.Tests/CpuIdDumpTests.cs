using System.Runtime.Intrinsics.X86;
using Xunit.Abstractions;

namespace VMDetector.Tests;

public class CpuIdDumpTests
{
    private readonly ITestOutputHelper _output;

    public CpuIdDumpTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void DumpHypervisorLeaves()
    {
        if (!X86Base.IsSupported) return;

        for (uint leaf = 0x40000000; leaf <= 0x40000005; leaf++)
        {
            var (eax, ebx, ecx, edx) = X86Base.CpuId(unchecked((int)leaf), 0);
            _output.WriteLine($"Leaf 0x{leaf:X8}: EAX=0x{eax:X8}, EBX=0x{ebx:X8}, ECX=0x{ecx:X8}, EDX=0x{edx:X8}");
        }
    }
}
