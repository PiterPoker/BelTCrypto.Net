using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>DER-кодек трёх вариантов DomainParameters.</summary>
internal sealed class BignDomainParametersCodec : IBignDomainParametersCodec
{
    public byte[] Encode(BignDomainParameters value)
    {
        if (value is null)
            throw new ArgumentNullException(nameof(value), "ASN-001: Модель DomainParameters не задана.");

        switch (value.Kind)
        {
            case BignDomainParameterKind.Named:
                return BignDerWriter.Oid(value.NamedCurveOid!);
            case BignDomainParameterKind.Implicit:
                return BignDerWriter.Null();
            case BignDomainParameterKind.Specified:
                BignCurveParameters p = value.Parameters!;
                if (BignValidation.IsZero(p.P) || BignValidation.IsZero(p.Q))
                    throw new ArgumentException("ASN-009: Значения p и q должны быть положительными.", nameof(value));

                byte[] version = BignDerWriter.PositiveInteger(1);
                byte[] fieldId = BignDerWriter.Sequence(
                    BignDerWriter.Oid(BignOids.PrimeField),
                    BignDerWriter.PositiveInteger(p.P));
                byte[] curve = BignDerWriter.Sequence(
                    BignDerWriter.OctetString(p.A),
                    BignDerWriter.OctetString(p.B),
                    BignDerWriter.BitString(p.Seed));
                var elements = new List<byte[]>
                {
                    version,
                    fieldId,
                    curve,
                    BignDerWriter.OctetString(p.Gy),
                    BignDerWriter.PositiveInteger(p.Q)
                };
                if (p.Cofactor != 1)
                    elements.Add(BignDerWriter.PositiveInteger(p.Cofactor));
                return BignDerWriter.Sequence([.. elements]);
            default:
                throw new ArgumentException("ASN-003: Неизвестный вариант DomainParameters.", nameof(value));
        }
    }

    public BignDomainParameters Decode(ReadOnlySpan<byte> der)
    {
        var outer = new BignDerReader(der);
        byte tag = outer.PeekTag();
        if (tag == 0x06)
        {
            string oid = outer.ReadOid();
            outer.EnsureEnd();
            return BignDomainParameters.Named(oid);
        }
        if (tag == 0x05)
        {
            outer.ReadNull();
            outer.EnsureEnd();
            return BignDomainParameters.Implicit;
        }
        if (tag != 0x30)
            throw new ArgumentException("ASN-003: Ожидался вариант specified, named или implicit.");

        var sequence = outer.ReadElement(0x30);
        outer.EnsureEnd();
        ReadOnlySpan<byte> version = sequence.ReadInteger();
        if (version.Length != 1 || version[0] != 1)
            throw new ArgumentException("ASN-009: Версия ECParameters должна быть равна 1.");

        var fieldId = sequence.ReadElement(0x30);
        string fieldType = fieldId.ReadOid();
        if (fieldType != BignOids.PrimeField)
            throw new ArgumentException("ASN-009: FieldID.fieldType должен быть bign-primefield.");
        byte[] pInteger = fieldId.ReadInteger("ASN-009").ToArray();
        fieldId.EnsureSequenceEnd();

        var curve = sequence.ReadElement(0x30);
        byte[] a = curve.ReadOctetString().ToArray();
        byte[] b = curve.ReadOctetString().ToArray();
        byte[] seed = curve.ReadBitString().ToArray();
        curve.EnsureSequenceEnd();
        byte[] gy = sequence.ReadOctetString().ToArray();
        byte[] qInteger = sequence.ReadInteger("ASN-009").ToArray();
        byte cofactor = 1;
        if (HasElement(sequence))
        {
            ReadOnlySpan<byte> encodedCofactor = sequence.ReadInteger("ASN-012");
            int significantLength = encodedCofactor.Length > 1 && encodedCofactor[0] == 0
                ? encodedCofactor.Length - 1
                : encodedCofactor.Length;
            if (significantLength > 1)
                throw new ArgumentException("ASN-012: Кофактор выходит за поддерживаемый диапазон byte.");
            if (encodedCofactor[^1] == 0)
                throw new ArgumentException("ASN-012: Кофактор должен быть положительным.");
            cofactor = encodedCofactor[^1];
        }
        sequence.EnsureSequenceEnd();

        int n = a.Length;
        if (n is not (32 or 48 or 64) || b.Length != n || gy.Length != n)
            throw new ArgumentException("ASN-010: Длины a, b и base должны совпадать и равняться 32, 48 или 64 байтам.");
        if (seed.Length != 8)
            throw new ArgumentException("ASN-011: Seed должен содержать ровно 64 бита.");

        byte[] p = BignDerReader.PositiveIntegerToLittleEndian(pInteger, n, "ASN-009");
        byte[] q = BignDerReader.PositiveIntegerToLittleEndian(qInteger, n, "ASN-009");
        var parameters = new BignCurveParameters(
            4 * n, p, a, b, seed, new byte[n], gy, q, cofactor);
        return BignDomainParameters.Specified(parameters);
    }

    private static bool HasElement(BignDerReader reader)
    {
        try
        {
            _ = reader.PeekTag();
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
