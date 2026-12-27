using AegisIP.Ipc;

namespace AegisIP.Core.Tests;

public sealed class IpcProtocolTests
{
    [Theory]
    [InlineData(1, 1)]
    [InlineData(1, 4)]
    public void NegotiateVersion_AcceptsRangesContainingCurrentVersion(int minimum, int maximum)
    {
        int version = PipeProtocol.NegotiateVersion(
            new ProtocolHandshakeRequest(minimum, maximum, "test-client"));

        Assert.Equal(PipeProtocol.CurrentVersion, version);
    }

    [Theory]
    [InlineData(2, 3)]
    [InlineData(0, 1)]
    [InlineData(2, 1)]
    public void NegotiateVersion_RejectsInvalidOrIncompatibleRanges(int minimum, int maximum)
    {
        Assert.Throws<PipeProtocolException>(() =>
            PipeProtocol.NegotiateVersion(
                new ProtocolHandshakeRequest(minimum, maximum, "test-client")));
    }
}
