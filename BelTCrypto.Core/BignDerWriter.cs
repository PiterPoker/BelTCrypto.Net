using System.Buffers;
using BelTCrypto.Core.Factories;

namespace BelTCrypto.Core;

/// <summary>Writer примитивов и последовательностей в каноническом DER.</summary>
internal sealed class BignDerWriter
{
    private readonly ArrayBufferWriter<byte> _buffer = new();

    internal void WriteRaw(ReadOnlySpan<byte> encoded) => Write(encoded);

    internal byte[] ToArray() => _buffer.WrittenSpan.ToArray();

    internal static byte[] Null() => EncodeTlv(0x05, default);

    internal static byte[] OctetString(ReadOnlySpan<byte> value) => EncodeTlv(0x04, value);

    internal static byte[] BitString(ReadOnlySpan<byte> value)
    {
        byte[] content = new byte[value.Length + 1];
        value.CopyTo(content.AsSpan(1));
        return EncodeTlv(0x03, content);
    }

    internal static byte[] Sequence(params byte[][] elements)
    {
        int contentLength = 0;
        foreach (byte[] element in elements)
            contentLength = checked(contentLength + element.Length);

        var writer = new BignDerWriter();
        writer.WriteTlvHeader(0x30, contentLength);
        foreach (byte[] element in elements)
            writer.WriteRaw(element);
        return writer.ToArray();
    }

    internal static byte[] PositiveInteger(ReadOnlySpan<byte> littleEndian)
    {
        int length = littleEndian.Length;
        while (length > 1 && littleEndian[length - 1] == 0)
            length--;

        bool signOctet = (littleEndian[length - 1] & 0x80) != 0;
        var writer = new BignDerWriter();
        writer.WriteTlvHeader(0x02, length + (signOctet ? 1 : 0));
        if (signOctet)
            writer.Write([0]);
        for (int i = length - 1; i >= 0; i--)
            writer.Write([littleEndian[i]]);
        return writer.ToArray();
    }

    internal static byte[] PositiveInteger(byte value)
    {
        if (value == 0)
            return EncodeTlv(0x02, [0]);
        return (value & 0x80) == 0
            ? EncodeTlv(0x02, [value])
            : EncodeTlv(0x02, [0, value]);
    }

    internal static byte[] Oid(string dottedOid) => BignOidCodecFactory.Create().Encode(dottedOid);

    private static byte[] EncodeTlv(byte tag, ReadOnlySpan<byte> content)
    {
        var writer = new BignDerWriter();
        writer.WriteTlvHeader(tag, content.Length);
        writer.Write(content);
        return writer.ToArray();
    }

    private void WriteTlvHeader(byte tag, int length)
    {
        Write([tag]);
        if (length < 128)
        {
            Write([(byte)length]);
            return;
        }

        int count = 1;
        for (int value = length; value >= 256; value >>= 8)
            count++;
        Write([(byte)(0x80 | count)]);
        for (int shift = (count - 1) * 8; shift >= 0; shift -= 8)
            Write([(byte)(length >> shift)]);
    }

    private void Write(ReadOnlySpan<byte> value)
    {
        value.CopyTo(_buffer.GetSpan(value.Length));
        _buffer.Advance(value.Length);
    }
}
