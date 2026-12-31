using BmsWache.Core.Events;
using Xunit;

namespace BmsWache.Tests;

public sealed class SecurityLogAccessSourceTests
{
    // Regression: the audit record renders the process id as hex, but
    // EventRecord.Properties returns it already decoded as a uint. Treating it
    // as a string yielded zero, and the watch loop discards everything at or
    // below PID 4 — so every event was silently dropped.
    [Theory]
    [InlineData((uint)7856, 7856)]
    [InlineData(7856, 7856)]
    [InlineData("0x1eb0", 7856)]
    [InlineData("1eb0", 7856)]
    [InlineData(" 0x1EB0 ", 7856)]
    public void ToProcessId_AcceptsEveryShapeTheLogUses(object value, int expected) =>
        Assert.Equal(expected, SecurityLogAccessSource.ToProcessId(value));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-number")]
    public void ToProcessId_FallsBackToZeroOnGarbage(object? value) =>
        Assert.Equal(0, SecurityLogAccessSource.ToProcessId(value));
}
