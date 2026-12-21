namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Транспорт ключа bign-keytransport (СТБ 34.101.45-2013, п. 7.2).
/// </summary>
public interface IBignKeyTransport
{
    /// <summary>Создаёт токен ключа для открытого ключа получателя.</summary>
    void Wrap(BignCurveParameters parameters, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> header, ReadOnlySpan<byte> publicKey, Span<byte> token);

    /// <summary>Разбирает токен личным ключом получателя.</summary>
    /// <returns>True при успешном разборе; false при некорректном токене или ключе.</returns>
    bool TryUnwrap(BignCurveParameters parameters, ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> header, ReadOnlySpan<byte> d, Span<byte> key);
}
