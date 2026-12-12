using System.Buffers.Binary;
using System.Globalization;

namespace DivineGuard.Core.Signatures;

/// <summary>
/// 32 baytlık SHA-256 özeti. Milyonlarca imzayı az bellekle tutmak için
/// string yerine 4 adet ulong olarak saklanır (imza başına 32 bayt).
/// </summary>
public readonly record struct Hash256(ulong A, ulong B, ulong C, ulong D) : IComparable<Hash256>
{
    public const int Size = 32;

    public static Hash256 FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new ArgumentException("SHA-256 32 bayt olmalı.", nameof(bytes));
        return new Hash256(
            BinaryPrimitives.ReadUInt64BigEndian(bytes[0..8]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[8..16]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[16..24]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[24..32]));
    }

    public static bool TryParse(ReadOnlySpan<char> hex, out Hash256 hash)
    {
        hash = default;
        hex = hex.Trim();
        if (hex.Length != 64) return false;
        if (!ulong.TryParse(hex[0..16], NumberStyles.AllowHexSpecifier, null, out var a) ||
            !ulong.TryParse(hex[16..32], NumberStyles.AllowHexSpecifier, null, out var b) ||
            !ulong.TryParse(hex[32..48], NumberStyles.AllowHexSpecifier, null, out var c) ||
            !ulong.TryParse(hex[48..64], NumberStyles.AllowHexSpecifier, null, out var d))
            return false;
        hash = new Hash256(a, b, c, d);
        return true;
    }

    public void WriteTo(Span<byte> dest)
    {
        BinaryPrimitives.WriteUInt64BigEndian(dest[0..8], A);
        BinaryPrimitives.WriteUInt64BigEndian(dest[8..16], B);
        BinaryPrimitives.WriteUInt64BigEndian(dest[16..24], C);
        BinaryPrimitives.WriteUInt64BigEndian(dest[24..32], D);
    }

    public int CompareTo(Hash256 other)
    {
        int c = A.CompareTo(other.A); if (c != 0) return c;
        c = B.CompareTo(other.B); if (c != 0) return c;
        c = C.CompareTo(other.C); if (c != 0) return c;
        return D.CompareTo(other.D);
    }

    public override string ToString() => $"{A:x16}{B:x16}{C:x16}{D:x16}";
}
