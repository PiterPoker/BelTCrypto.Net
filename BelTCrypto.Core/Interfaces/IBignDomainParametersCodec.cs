namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// DER-кодек DomainParameters (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public interface IBignDomainParametersCodec
{
    /// <summary>Кодирует один из вариантов specified, named или implicit.</summary>
    /// <param name="value">Параметры области определения.</param>
    byte[] Encode(BignDomainParameters value);

    /// <summary>Строго декодирует один полный DER-объект DomainParameters.</summary>
    /// <param name="der">Каноническое DER-представление без дополнительных байтов.</param>
    BignDomainParameters Decode(ReadOnlySpan<byte> der);
}
