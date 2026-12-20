using System.Globalization;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// DER-кодек идентификаторов объектов (СТБ 34.101.45-2013, Приложение А).
/// </summary>
internal sealed class BignOidCodec : IBignOidCodec
{
    public byte[] Encode(string dottedOid)
    {
        ArgumentNullException.ThrowIfNull(dottedOid);
        string[] parts = dottedOid.Split('.');
        if (parts.Length < 2)
            throw Error("OID-001", "OID должен содержать не менее двух компонентов.");

        var components = new uint[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            if (!uint.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out components[i]))
            {
                if (parts[i].Length > 0 && parts[i].All(c => c is >= '0' and <= '9'))
                    throw Error("OID-007", "Компонент OID превышает UInt32.MaxValue.");
                throw Error("OID-003", "Некорректная десятичная точечная запись OID.");
            }
        }

        return Encode(components);
    }

    public byte[] Encode(IReadOnlyList<uint> components)
    {
        ArgumentNullException.ThrowIfNull(components);
        ValidateComponents(components);

        ulong first = 40UL * components[0] + components[1];
        long valueLength = Base128Length(first);
        for (int i = 2; i < components.Count; i++)
            valueLength += Base128Length(components[i]);

        int lengthOctets = valueLength < 128 ? 1 : 1 + UInt64Length((ulong)valueLength);
        long derLength = 1L + lengthOctets + valueLength;
        if (derLength > Array.MaxLength)
            throw Error("OID-007", "Размер DER-представления OID превышает поддерживаемый предел.");

        byte[] result = new byte[(int)derLength];
        int offset = 0;
        result[offset++] = 0x06;
        WriteLength(result, ref offset, (ulong)valueLength);
        WriteBase128(result, ref offset, first);
        for (int i = 2; i < components.Count; i++)
            WriteBase128(result, ref offset, components[i]);

        return result;
    }

    public uint[] Decode(ReadOnlySpan<byte> derOid)
    {
        if (derOid.Length < 2)
            throw Error("OID-004", "DER-представление OID должно содержать тег и длину.");
        if (derOid[0] != 0x06)
            throw Error("OID-004", "DER-представление OID должно начинаться с тега 06.");

        int offset = 1;
        ulong valueLength = ReadLength(derOid, ref offset);
        if (valueLength == 0)
            throw Error("OID-001", "Значение OID не должно быть пустым.");
        if (valueLength > int.MaxValue || (ulong)(derOid.Length - offset) != valueLength)
            throw Error("OID-005", "Объявленная длина OID не совпадает с размером входных данных.");

        int end = offset + (int)valueLength;
        var values = new List<uint>();
        while (offset < end)
        {
            bool firstOctet = true;
            uint value = 0;
            while (true)
            {
                if (offset >= end)
                    throw Error("OID-008", "Base-128-компонент OID не завершён.");

                byte octet = derOid[offset++];
                if (firstOctet && octet == 0x80)
                    throw Error("OID-008", "Base-128-компонент OID содержит неканоническую ведущую группу.");
                firstOctet = false;

                uint digit = (uint)(octet & 0x7F);
                if (value > (uint.MaxValue - digit) / 128U)
                    throw Error("OID-009", "Base-128-компонент OID превышает UInt32.MaxValue.");
                value = value * 128U + digit;

                if ((octet & 0x80) == 0)
                    break;
            }
            values.Add(value);
        }

        if (values.Count == 0)
            throw Error("OID-001", "Значение OID не должно быть пустым.");

        uint first = values[0];
        var components = new uint[values.Count + 1];
        if (first < 40)
        {
            components[0] = 0;
            components[1] = first;
        }
        else if (first < 80)
        {
            components[0] = 1;
            components[1] = first - 40;
        }
        else
        {
            components[0] = 2;
            components[1] = first - 80;
        }

        for (int i = 1; i < values.Count; i++)
            components[i + 1] = values[i];
        return components;
    }

    public string DecodeToString(ReadOnlySpan<byte> derOid) =>
        string.Join('.', Decode(derOid).Select(c => c.ToString(CultureInfo.InvariantCulture)));

    private static void ValidateComponents(IReadOnlyList<uint> components)
    {
        if (components.Count < 2)
            throw Error("OID-001", "OID должен содержать не менее двух компонентов.");
        if (components[0] > 2 || (components[0] < 2 && components[1] >= 40))
            throw Error("OID-002", "Недопустимые первые компоненты OID.");
        if (components[0] == 2 && components[1] > uint.MaxValue - 80U)
            throw Error("OID-007", "Первое объединённое число OID превышает UInt32.MaxValue.");
    }

    private static int Base128Length(ulong value)
    {
        int length = 1;
        while (value >= 128)
        {
            value >>= 7;
            length++;
        }
        return length;
    }

    private static int UInt64Length(ulong value)
    {
        int length = 1;
        while (value >= 256)
        {
            value >>= 8;
            length++;
        }
        return length;
    }

    private static void WriteBase128(byte[] destination, ref int offset, ulong value)
    {
        int shift = (Base128Length(value) - 1) * 7;
        while (shift > 0)
        {
            destination[offset++] = (byte)(0x80 | ((value >> shift) & 0x7F));
            shift -= 7;
        }
        destination[offset++] = (byte)(value & 0x7F);
    }

    private static void WriteLength(byte[] destination, ref int offset, ulong length)
    {
        if (length < 128)
        {
            destination[offset++] = (byte)length;
            return;
        }

        int count = UInt64Length(length);
        destination[offset++] = (byte)(0x80 | count);
        for (int shift = (count - 1) * 8; shift >= 0; shift -= 8)
            destination[offset++] = (byte)(length >> shift);
    }

    private static ulong ReadLength(ReadOnlySpan<byte> source, ref int offset)
    {
        byte first = source[offset++];
        if (first == 0x80)
            throw Error("OID-004", "Неопределённая длина DER OID запрещена.");
        if (first < 0x80)
            return first;

        int count = first & 0x7F;
        if (count > source.Length - offset)
            throw Error("OID-005", "Длинная форма длины DER OID обрезана.");
        if (source[offset] == 0 || count > 8)
            throw Error("OID-006", "Длина DER OID представлена неканонически.");

        ulong length = 0;
        for (int i = 0; i < count; i++)
            length = (length << 8) | source[offset++];
        if (length < 128)
            throw Error("OID-006", "Для длины менее 128 должна использоваться короткая форма.");
        return length;
    }

    private static ArgumentException Error(string code, string message) =>
        new($"{code}: {message}");
}
