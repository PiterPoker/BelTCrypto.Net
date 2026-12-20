namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Идентификационная электронная цифровая подпись bign-ibs
/// (СТБ 34.101.45-2013, Приложение В).
/// </summary>
public interface IBignIdentitySignatureService
{
    /// <summary>Извлекает пару ключей из подписи идентификатора с готовым хэш-значением (В.2.3).</summary>
    bool TryExtractHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> trustedPublicKey,
        Span<byte> privateKey, Span<byte> publicKey);

    /// <summary>Извлекает пару ключей из подписи идентификатора bign-ibs-with-hbelt (В.2.3).</summary>
    bool TryExtract(BignCurveParameters parameters, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> trustedPublicKey,
        Span<byte> privateKey, Span<byte> publicKey);

    /// <summary>Вырабатывает идентификационную подпись со случайным k (В.2.4).</summary>
    void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> privateKey,
        Span<byte> signature);

    /// <summary>Вырабатывает идентификационную подпись с k по bign-genk (В.2.4).</summary>
    void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Вырабатывает подпись сообщения bign-ibs-with-hbelt со случайным k.</summary>
    void Sign(BignCurveParameters parameters, ReadOnlySpan<byte> id, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> privateKey, Span<byte> signature);

    /// <summary>Вырабатывает детерминированную подпись сообщения bign-ibs-with-hbelt.</summary>
    void SignDeterministic(BignCurveParameters parameters, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Проверяет идентификационную подпись с готовыми хэш-значениями (В.2.5).</summary>
    bool VerifyHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> trustedPublicKey);

    /// <summary>Проверяет идентификационную подпись сообщения bign-ibs-with-hbelt (В.2.5).</summary>
    bool Verify(BignCurveParameters parameters, ReadOnlySpan<byte> id, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> trustedPublicKey);
}
