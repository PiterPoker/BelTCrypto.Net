using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Services;

/// <summary>
/// Валидация входов OTP-сервисов Net-слоя (коды ошибок BRNG-NET-105/106).
/// </summary>
internal static class OtpServiceValidation
{
    public static void EnsureNonEmptyKey(ISecureCryptoKey key, string paramName = "key")
    {
        if (key.Length == 0)
            throw new ArgumentException("Ключ OTP не должен быть пустым (BRNG-NET-105).", paramName);
    }

    public static void EnsureDigits(int digits, string paramName = "digits")
    {
        if (digits is not (6 or 7 or 8))
            throw new ArgumentException("Количество цифр d пароля должно быть 6, 7 или 8 (BRNG-NET-106).", paramName);
    }

    public static void EnsureNonNegative(int value, string paramName)
    {
        if (value < 0)
            throw new ArgumentException($"Параметр {paramName} не должен быть отрицательным (BRNG-NET-106).", paramName);
    }
}
