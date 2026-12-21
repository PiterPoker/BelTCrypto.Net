namespace BelTCrypto.Net.Interfaces;

/// <summary>Операции ЭЦП bign с защищённым личным ключом.</summary>
public interface IManagedBignSignatureProvider
{
    /// <summary>Вырабатывает детерминированную подпись сообщения bign-with-hbelt.</summary>
    void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Вырабатывает детерминированную подпись готового хэш-значения.</summary>
    void SignHashDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> additionalData, Span<byte> signature);
}
