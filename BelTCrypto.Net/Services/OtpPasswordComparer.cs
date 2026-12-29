namespace BelTCrypto.Net.Services;

/// <summary>
/// Константное по времени сравнение одноразовых паролей (строки десятичных цифр).
/// Несовпадение длин даёт результат false без посимвольного сравнения.
/// </summary>
internal static class OtpPasswordComparer
{
    public static bool EqualsConstantTime(string password, string expected)
    {
        if (password.Length != expected.Length)
            return false;

        int diff = 0;
        for (int i = 0; i < password.Length; i++)
            diff |= password[i] ^ expected[i];
        return diff == 0;
    }
}
