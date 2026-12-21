using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>DER-кодек AlgorithmIdentifier.</summary>
internal sealed class BignAlgorithmIdentifierCodec : IBignAlgorithmIdentifierCodec
{
    public byte[] Encode(BignAlgorithmIdentifier value)
    {
        if (value is null)
            throw new ArgumentNullException(nameof(value), "ASN-001: Модель AlgorithmIdentifier не задана.");

        byte[] parameters = value.Parameters.Kind switch
        {
            BignAlgorithmParameterKind.Null => BignDerWriter.Null(),
            BignAlgorithmParameterKind.HashOid => BignDerWriter.Oid(value.Parameters.HashOid!),
            BignAlgorithmParameterKind.DomainParameters => new BignDomainParametersCodec()
                .Encode(value.Parameters.DomainParameters!),
            _ => throw new ArgumentException("ASN-005: Для алгоритма обязательны параметры.", nameof(value))
        };
        return BignDerWriter.Sequence(BignDerWriter.Oid(value.AlgorithmOid), parameters);
    }

    public BignAlgorithmIdentifier Decode(ReadOnlySpan<byte> der)
    {
        var outer = new BignDerReader(der);
        var sequence = outer.ReadElement(0x30);
        outer.EnsureEnd();
        string algorithmOid = sequence.ReadOid();
        BignAlgorithmParameters parameters;

        if (algorithmOid is BignOids.WithHspec or BignOids.IbsWithHspec)
        {
            RequireParameter(sequence, algorithmOid);
            if (sequence.PeekTag() != 0x06)
                throw new ArgumentException("ASN-007: Для bign-with-hspec требуется OID хэш-функции.");
            parameters = BignAlgorithmParameters.FromHashOid(sequence.ReadOid());
        }
        else if (algorithmOid is BignOids.WithHbelt or BignOids.KeyTransport or BignOids.IbsWithHbelt)
        {
            RequireParameter(sequence, algorithmOid);
            if (sequence.PeekTag() != 0x05)
                throw new ArgumentException("ASN-007: Для алгоритма требуются параметры NULL.");
            sequence.ReadNull();
            parameters = BignAlgorithmParameters.Null;
        }
        else if (algorithmOid == BignOids.PublicKey)
        {
            RequireParameter(sequence, algorithmOid);
            parameters = BignAlgorithmParameters.FromDomainParameters(
                new BignDomainParametersCodec().Decode(sequence.ReadEncodedElement(sequence.PeekTag())));
        }
        else
        {
            throw new ArgumentException("ASN-006: Неизвестный или неподдерживаемый OID алгоритма.");
        }

        sequence.EnsureSequenceEnd();
        return new BignAlgorithmIdentifier(algorithmOid, parameters);
    }

    private static void RequireParameter(BignDerReader sequence, string algorithmOid)
    {
        try
        {
            _ = sequence.PeekTag();
        }
        catch (ArgumentException)
        {
            throw new ArgumentException($"ASN-005: Для алгоритма {algorithmOid} обязательны параметры.");
        }
    }
}
