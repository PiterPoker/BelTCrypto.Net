namespace BelTCrypto.Net.Interfaces;

/// <summary>Разбор токена bign-keytransport с защищённым личным ключом.</summary>
public interface IManagedBignKeyTransportProvider
{
    /// <summary>Пытается разобрать токен ключа.</summary>
    /// <returns>True при успешном разборе; false при некорректном токене или ключе.</returns>
    bool TryUnwrap(ISecureBignPrivateKey key, ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> header, Span<byte> unwrappedKey);
}
