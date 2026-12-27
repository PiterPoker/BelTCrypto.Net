using System.Globalization;

namespace BelTCrypto.Core;

/// <summary>
/// Вспомогательный алгоритм otp-dt: построение пароля по имитовставке (СТБ 34.101.47-2017, Приложение А, otp-dt).
/// </summary>
internal static class OtpTruncation
{
    // 10^d для d в диапазоне 4..9.
    private static readonly uint[] PowersOfTen = [10_000u, 100_000u, 1_000_000u, 10_000_000u, 100_000_000u, 1_000_000_000u];

    // Форматы вывода с фиксированным числом десятичных цифр.
    private static readonly string[] Formats = ["D4", "D5", "D6", "D7", "D8", "D9"];

    /// <summary>
    /// Выполняет алгоритм otp-dt: t = Y_{n-1} mod 16; r = (Y_t…Y_{t+3}) big-endian, младшие 31 бит;
    /// R = r mod 10^d; возврат R как строки из d цифр с ведущими нулями (СТБ 34.101.47, Приложение А, otp-dt).
    /// </summary>
    public static string Compute(int digits, ReadOnlySpan<byte> mac)
    {
        if (mac.Length != 32)
            throw new ArgumentException("Имитовставка Y должна быть 32 байта (256 бит).", nameof(mac));
        if (digits is < 4 or > 9)
            throw new ArgumentException("Количество цифр d должно быть в диапазоне 4..9.", nameof(digits));

        // Шаг 1: t ← Y_{n-1} mod 16.
        int t = mac[^1] & 0x0F;
        // Шаг 2: r ← Y_t·2^24 + Y_{t+1}·2^16 + Y_{t+2}·2^8 + Y_{t+3} (big-endian).
        uint r = ((uint)mac[t] << 24) | ((uint)mac[t + 1] << 16) | ((uint)mac[t + 2] << 8) | mac[t + 3];
        // Шаг 3: r ← r mod 2^31.
        r &= 0x7FFFFFFFu;
        // Шаги 4–5: R ← r mod 10^d; возврат строки из d цифр.
        int index = digits - 4;
        return (r % PowersOfTen[index]).ToString(Formats[index], CultureInfo.InvariantCulture);
    }
}
