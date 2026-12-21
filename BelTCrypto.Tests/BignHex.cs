namespace BelTCrypto.Tests;

/// <summary>
/// Хелпер для разбора констант стандарта: hex-строка little-endian октетов
/// (как напечатано в СТБ 34.101.45-2013, слова по 32 бита) в октетную строку.
/// Пробелы игнорируются, байты берутся попарно в порядке следования.
/// </summary>
internal static class BignHex
{
    internal static byte[] ToBytes(string hexBytes)
    {
        string compact = hexBytes.Replace(" ", string.Empty);
        byte[] result = new byte[compact.Length / 2];
        for (int i = 0; i < result.Length; i++)
            result[i] = Convert.ToByte(compact.Substring(i * 2, 2), 16);

        return result;
    }

    internal static byte[] Repeat(byte first, byte second, int totalBytes)
    {
        byte[] result = new byte[totalBytes];
        result[0] = first;
        result[1] = second;
        for (int i = 2; i < totalBytes; i++) result[i] = 0xFF;
        return result;
    }
}
