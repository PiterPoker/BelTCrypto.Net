namespace BelTCrypto.Core;

/// <summary>
/// Неизменяемая модель SubjectPublicKeyInfo с защитным копированием открытого ключа.
/// </summary>
public sealed class BignSubjectPublicKeyInfo
{
    private readonly byte[] _publicKey;

    /// <summary>Создаёт модель и проверяет согласованность длины ключа с параметрами.</summary>
    /// <param name="parameters">Параметры области определения.</param>
    /// <param name="publicKey">Открытый ключ x_Q ‖ y_Q (little-endian, 2n байт).</param>
    public BignSubjectPublicKeyInfo(BignDomainParameters parameters, ReadOnlySpan<byte> publicKey)
    {
        if (parameters is null)
            throw new ArgumentNullException(nameof(parameters), "ASN-001: DomainParameters не заданы.");
        if (publicKey.Length is not (64 or 96 or 128))
            throw new ArgumentException("ASN-013: Открытый ключ должен содержать 64, 96 или 128 байт.", nameof(publicKey));

        int? expectedLength = parameters.Kind switch
        {
            BignDomainParameterKind.Specified => 2 * parameters.Parameters!.OperandBytes,
            BignDomainParameterKind.Named => parameters.NamedCurveOid switch
            {
                BignOids.Curve256 => 64,
                BignOids.Curve384 => 96,
                BignOids.Curve512 => 128,
                _ => null
            },
            _ => null
        };
        if (expectedLength.HasValue && publicKey.Length != expectedLength.Value)
            throw new ArgumentException("ASN-013: Длина открытого ключа не соответствует параметрам кривой.", nameof(publicKey));

        Parameters = parameters;
        _publicKey = publicKey.ToArray();
    }

    /// <summary>Параметры области определения.</summary>
    public BignDomainParameters Parameters { get; }

    /// <summary>Независимая копия открытого ключа x_Q ‖ y_Q.</summary>
    public byte[] PublicKey => (byte[])_publicKey.Clone();
}
