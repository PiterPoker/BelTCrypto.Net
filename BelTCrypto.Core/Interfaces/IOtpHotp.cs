namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс генерации одноразовых паролей в режиме HOTP (СТБ 34.101.47-2017, Приложение А, otp-hotp).
/// </summary>
public interface IOtpHotp
{
    /// <summary>
    /// Генерирует одноразовый пароль R в режиме HOTP (СТБ 34.101.47, Приложение А, otp-hotp).
    /// </summary>
    /// <param name="key">Секретный ключ K, непустая октетная строка.</param>
    /// <param name="counter">Счётчик C (по модулю 2^64).</param>
    /// <param name="digits">Количество цифр d в пароле: 6, 7 или 8.</param>
    /// <returns>Строка из ровно d десятичных цифр (с ведущими нулями).</returns>
    string GenerateHotp(ReadOnlySpan<byte> key, ulong counter, int digits);
}
