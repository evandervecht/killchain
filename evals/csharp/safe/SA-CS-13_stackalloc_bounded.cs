using System;

public static class Parser
{
    private const int StackLimit = 256;

    public static int Checksum(int length)
    {
        Span<byte> buffer = length <= StackLimit ? stackalloc byte[StackLimit] : new byte[length];
        buffer = buffer.Slice(0, length);
        buffer.Fill(1);
        int sum = 0;
        foreach (var b in buffer) sum += b;
        return sum;
    }
}
