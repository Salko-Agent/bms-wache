using BmsWache.Core.Events;
using Xunit;

namespace BmsWache.Tests;

public sealed class SecurityLogAccessSourceTests
{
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
