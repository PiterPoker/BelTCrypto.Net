namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс генерации одноразовых паролей в режиме TOTP (СТБ 34.101.47-2017, Приложение А, otp-totp).
/// </summary>
public interface IOtpTotp
{
    /// <summary>
    /// Генерирует одноразовый пароль R в режиме TOTP (СТБ 34.101.47, Приложение А, otp-totp).
    /// Округлённая отметка T = floor((tUnix - T0) / Ts) используется вместо счётчика HOTP.
    /// </summary>
    /// <param name="key">Секретный ключ K, непустая октетная строка.</param>
    /// <param name="tUnix">Отметка текущего времени в секундах с 01.01.1970 UTC.</param>
    /// <param name="t0">Базовая отметка времени T0.</param>
    /// <param name="timeStepSeconds">Шаг времени Ts в секундах, натуральное число (≥ 1).</param>
    /// <param name="digits">Количество цифр d в пароле: 6, 7 или 8.</param>
    /// <returns>Строка из ровно d десятичных цифр (с ведущими нулями).</returns>
    string GenerateTotp(ReadOnlySpan<byte> key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits);
}
