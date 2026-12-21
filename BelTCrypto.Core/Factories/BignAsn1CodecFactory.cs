using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика DER-кодеков ASN.1-типов bign (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public static class BignAsn1CodecFactory
{
    /// <summary>Создаёт кодек AlgorithmIdentifier.</summary>
    public static IBignAlgorithmIdentifierCodec CreateAlgorithmIdentifier() => new BignAlgorithmIdentifierCodec();

    /// <summary>Создаёт кодек DomainParameters.</summary>
    public static IBignDomainParametersCodec CreateDomainParameters() => new BignDomainParametersCodec();

    /// <summary>Создаёт кодек SubjectPublicKeyInfo.</summary>
    public static IBignSubjectPublicKeyInfoCodec CreateSubjectPublicKeyInfo() => new BignSubjectPublicKeyInfoCodec();

    /// <summary>Создаёт кодек значений ЭЦП и ИЭЦП.</summary>
    public static IBignSignatureValueCodec CreateSignatureValue() => new BignSignatureValueCodec();

    /// <summary>Создаёт кодек токена bign-keytransport.</summary>
    public static IBignKeyTokenCodec CreateKeyToken() => new BignKeyTokenCodec();
}
