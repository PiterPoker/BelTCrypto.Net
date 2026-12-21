namespace BelTCrypto.Net.Interfaces;

/// <summary>Операции идентификационной ЭЦП bign-ibs с защищённым личным ключом.</summary>
public interface IManagedBignIdentitySignatureProvider
{
    /// <summary>Вырабатывает детерминированную подпись сообщения bign-ibs-with-hbelt.</summary>
    void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Вырабатывает детерминированную подпись готовых хэш-значений.</summary>
    void SignHashDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash,
        ReadOnlySpan<byte> additionalData, Span<byte> signature);
}
