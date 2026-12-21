using BelTCrypto.Core.Factories;

namespace BelTCrypto.Core;

/// <summary>Строгий Reader одного или вложенного канонического DER TLV.</summary>
internal ref struct BignDerReader
{
    private readonly ReadOnlySpan<byte> _source;
    private int _offset;

    internal BignDerReader(ReadOnlySpan<byte> source)
    {
        _source = source;
        _offset = 0;
    }

    internal byte PeekTag()
    {
        if (_offset >= _source.Length)
            throw Error("ASN-002", "DER-объект пуст или усечён.");
        return _source[_offset];
    }

    internal BignDerReader ReadElement(byte expectedTag)
    {
        ReadOnlySpan<byte> content = ReadElementContent(expectedTag);
        return new BignDerReader(content);
    }

    internal byte[] ReadEncodedElement(byte expectedTag)
    {
        int start = _offset;
        _ = ReadElementContent(expectedTag);
        return _source[start.._offset].ToArray();
    }

    internal ReadOnlySpan<byte> ReadOctetString() => ReadElementContent(0x04);

    internal ReadOnlySpan<byte> ReadBitString()
    {
        ReadOnlySpan<byte> content = ReadElementContent(0x03);
        if (content.Length == 0)
            throw Error("ASN-004", "BIT STRING должен содержать октет числа неиспользуемых битов.");
        if (content[0] != 0)
            throw Error("ASN-011", "Для BIT STRING задачи число неиспользуемых битов должно быть равно нулю.");
        return content[1..];
    }

    internal void ReadNull()
    {
        if (!ReadElementContent(0x05).IsEmpty)
            throw Error("ASN-002", "NULL должен иметь нулевую длину.");
    }

    internal ReadOnlySpan<byte> ReadInteger(string negativeCode = "ASN-004")
    {
        ReadOnlySpan<byte> content = ReadElementContent(0x02);
        if (content.IsEmpty)
            throw Error("ASN-002", "INTEGER не должен быть пустым.");
        if ((content[0] & 0x80) != 0)
            throw Error(negativeCode, "Поддерживаются только положительные INTEGER.");
        if (content.Length > 1 && content[0] == 0 && (content[1] & 0x80) == 0)
            throw Error("ASN-004", "INTEGER закодирован неминимально.");
        return content;
    }

    internal string ReadOid()
    {
        byte[] encoded = ReadEncodedElement(0x06);
        try
        {
            return BignOidCodecFactory.Create().DecodeToString(encoded);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"ASN-004: Неканонический OID. {ex.Message}");
        }
    }

    internal void EnsureEnd()
    {
        if (_offset != _source.Length)
            throw Error("ASN-002", "После завершения DER-объекта обнаружены дополнительные байты.");
    }

    internal void EnsureSequenceEnd()
    {
        if (_offset != _source.Length)
            throw Error("ASN-003", "SEQUENCE содержит неверное число элементов.");
    }

    internal static byte[] PositiveIntegerToLittleEndian(ReadOnlySpan<byte> content, int operandBytes, string zeroCode)
    {
        int significantLength = content.Length > 1 && content[0] == 0 ? content.Length - 1 : content.Length;
        if (significantLength == 1 && content[^1] == 0)
            throw Error(zeroCode, "Значение INTEGER должно быть положительным.");
        if (significantLength > operandBytes)
            throw Error("ASN-016", $"Значение INTEGER не помещается в {operandBytes} байт.");

        byte[] result = new byte[operandBytes];
        int sourceIndex = content.Length;
        for (int i = 0; i < significantLength; i++)
            result[i] = content[--sourceIndex];
        return result;
    }

    private ReadOnlySpan<byte> ReadElementContent(byte expectedTag)
    {
        if (_offset >= _source.Length)
            throw Error("ASN-002", "DER-объект пуст или усечён.");
        if (_source[_offset++] != expectedTag)
            throw Error("ASN-003", $"Ожидался DER-тег {expectedTag:X2}.");
        if (_offset >= _source.Length)
            throw Error("ASN-002", "DER-объект не содержит октет длины.");

        byte first = _source[_offset++];
        int length;
        if (first < 0x80)
        {
            length = first;
        }
        else
        {
            if (first == 0x80)
                throw Error("ASN-004", "Неопределённая длина запрещена в DER.");
            int count = first & 0x7F;
            if (count == 0 || count > 4 || count > _source.Length - _offset)
                throw Error("ASN-002", "Длина DER-объекта усечена или переполняет поддерживаемый диапазон.");
            if (_source[_offset] == 0)
                throw Error("ASN-004", "Длинная форма длины закодирована неминимально.");

            length = 0;
            for (int i = 0; i < count; i++)
                length = (length << 8) | _source[_offset++];
            if (length < 128)
                throw Error("ASN-004", "Для длины менее 128 требуется короткая форма.");
        }

        if (length > _source.Length - _offset)
            throw Error("ASN-002", "Объявленная длина превышает размер входных данных.");
        ReadOnlySpan<byte> content = _source.Slice(_offset, length);
        _offset += length;
        return content;
    }

    private static ArgumentException Error(string code, string message) => new($"{code}: {message}");
}
