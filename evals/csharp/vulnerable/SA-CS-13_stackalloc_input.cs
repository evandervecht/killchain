using System;

public static class Parser
{
    public static int Checksum(int length)
    {
        Span<byte> buffer = stackalloc byte[length];
        buffer.Fill(1);
        int sum = 0;
        foreach (var b in buffer) sum += b;
        return sum;
    }
}
