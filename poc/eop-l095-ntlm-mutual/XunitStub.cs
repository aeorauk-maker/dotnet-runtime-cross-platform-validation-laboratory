namespace Xunit;

public static class Assert
{
    public static void True(bool condition, string? message = null)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message ?? "Assert.True failed");
        }
    }

    public static void False(bool condition, string? message = null)
    {
        if (condition)
        {
            throw new InvalidOperationException(message ?? "Assert.False failed");
        }
    }

    public static void NotNull(object? value, string? message = null)
    {
        if (value is null)
        {
            throw new InvalidOperationException(message ?? "Assert.NotNull failed");
        }
    }

    public static void Null(object? value, string? message = null)
    {
        if (value is not null)
        {
            throw new InvalidOperationException(message ?? "Assert.Null failed");
        }
    }

    public static void Equal<T>(T expected, T actual, string? message = null)
    {
        if (expected is byte[] expectedBytes && actual is byte[] actualBytes)
        {
            if (!expectedBytes.AsSpan().SequenceEqual(actualBytes))
            {
                throw new InvalidOperationException(message ?? "Assert.Equal failed for byte arrays");
            }
            return;
        }

        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException(message ?? $"Assert.Equal failed: expected {expected}, actual {actual}");
        }
    }

    public static void Fail(string message)
    {
        throw new InvalidOperationException(message);
    }
}
