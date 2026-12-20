namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Выработка и проверка электронной цифровой подписи bign
/// (СТБ 34.101.45-2013, п. 7.1).
/// </summary>
public interface IBignSignatureService
{
    /// <summary>Вырабатывает подпись готового хэш-значения со случайным k.</summary>
    void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> d, Span<byte> signature);

    /// <summary>Вырабатывает подпись готового хэш-значения с k по bign-genk.</summary>
    void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Проверяет подпись готового хэш-значения.</summary>
    bool VerifyHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey);

    /// <summary>Вырабатывает подпись сообщения bign-with-hbelt со случайным k.</summary>
    void Sign(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> d, Span<byte> signature);

    /// <summary>Вырабатывает детерминированную подпись сообщения bign-with-hbelt.</summary>
    void SignDeterministic(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> d, ReadOnlySpan<byte> additionalData, Span<byte> signature);

    /// <summary>Проверяет подпись сообщения bign-with-hbelt.</summary>
    bool Verify(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey);
}
