using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>DER-кодек SubjectPublicKeyInfo с проверкой bign-valpubkey.</summary>
internal sealed class BignSubjectPublicKeyInfoCodec : IBignSubjectPublicKeyInfoCodec
{
    public byte[] Encode(BignSubjectPublicKeyInfo value)
    {
        if (value is null)
            throw new ArgumentNullException(nameof(value), "ASN-001: Модель SubjectPublicKeyInfo не задана.");

        var algorithm = new BignAlgorithmIdentifier(
            BignOids.PublicKey,
            BignAlgorithmParameters.FromDomainParameters(value.Parameters));
        return BignDerWriter.Sequence(
            new BignAlgorithmIdentifierCodec().Encode(algorithm),
            BignDerWriter.BitString(value.PublicKey));
    }

    public BignSubjectPublicKeyInfo Decode(ReadOnlySpan<byte> der)
    {
        var outer = new BignDerReader(der);
        var sequence = outer.ReadElement(0x30);
        outer.EnsureEnd();
        byte[] encodedAlgorithm = sequence.ReadEncodedElement(0x30);
        var algorithm = new BignAlgorithmIdentifierCodec().Decode(encodedAlgorithm);
        if (algorithm.AlgorithmOid != BignOids.PublicKey ||
            algorithm.Parameters.Kind != BignAlgorithmParameterKind.DomainParameters)
        {
            throw new ArgumentException("ASN-007: SubjectPublicKeyInfo требует bign-pubkey с DomainParameters.");
        }

        byte[] publicKey = sequence.ReadBitString().ToArray();
        sequence.EnsureSequenceEnd();
        var result = new BignSubjectPublicKeyInfo(algorithm.Parameters.DomainParameters!, publicKey);
        BignCurveParameters? parameters = ResolveParameters(result.Parameters);
        if (parameters is not null && !BignKeyServiceFactory.Create().ValidatePublicKey(parameters, publicKey))
            throw new ArgumentException("ASN-015: Открытый ключ не прошёл проверку bign-valpubkey.");
        return result;
    }

    private static BignCurveParameters? ResolveParameters(BignDomainParameters parameters) => parameters.Kind switch
    {
        BignDomainParameterKind.Specified => parameters.Parameters,
        BignDomainParameterKind.Named => BignCurveParametersFactory.Get(parameters.NamedCurveOid! switch
        {
            BignOids.Curve256 => BignNamedCurve.Curve256V1,
            BignOids.Curve384 => BignNamedCurve.Curve384V1,
            BignOids.Curve512 => BignNamedCurve.Curve512V1,
            _ => throw new ArgumentException("ASN-008: Неизвестный OID именованной кривой.")
        }),
        _ => null
    };
}
