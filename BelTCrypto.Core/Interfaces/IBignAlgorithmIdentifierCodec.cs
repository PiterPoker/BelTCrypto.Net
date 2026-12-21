namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// DER-кодек AlgorithmIdentifier (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public interface IBignAlgorithmIdentifierCodec
{
    /// <summary>Кодирует один полный DER-объект AlgorithmIdentifier.</summary>
    /// <param name="value">Идентификатор алгоритма и обязательные параметры.</param>
    byte[] Encode(BignAlgorithmIdentifier value);

    /// <summary>Строго декодирует один полный DER-объект AlgorithmIdentifier.</summary>
    /// <param name="der">Каноническое DER-представление без дополнительных байтов.</param>
    BignAlgorithmIdentifier Decode(ReadOnlySpan<byte> der);
}
