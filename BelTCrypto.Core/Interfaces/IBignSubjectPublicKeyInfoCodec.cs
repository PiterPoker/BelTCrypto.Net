namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// DER-кодек SubjectPublicKeyInfo (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public interface IBignSubjectPublicKeyInfoCodec
{
    /// <summary>Кодирует алгоритм bign-pubkey и открытый ключ.</summary>
    /// <param name="value">Параметры кривой и открытый ключ x_Q ‖ y_Q.</param>
    byte[] Encode(BignSubjectPublicKeyInfo value);

    /// <summary>Строго декодирует SubjectPublicKeyInfo и проверяет открытый ключ по bign-valpubkey.</summary>
    /// <param name="der">Каноническое DER-представление без дополнительных байтов.</param>
    BignSubjectPublicKeyInfo Decode(ReadOnlySpan<byte> der);
}
