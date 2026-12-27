namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс алгоритма выработки имитовставки в режиме HMAC (СТБ 34.101.47-2017, п. 6.1, hmac-hbelt).
/// </summary>
public interface IBrngHmac
{
    /// <summary>
    /// Вычисляет имитовставку Y сообщения X на ключе K (СТБ 34.101.47, п. 6.1.4).
    /// </summary>
    /// <param name="key">Ключ K произвольной длины (включая пустой).</param>
    /// <param name="data">Сообщение X произвольной длины (включая пустое).</param>
    /// <param name="mac">Выходной буфер для имитовставки Y, строго 32 байта (256 бит).</param>
    void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac);

    /// <summary>
    /// Проверяет имитовставку сообщения сравнением в константном времени (СТБ 34.101.47, п. 6.1.4).
    /// </summary>
    /// <param name="key">Ключ K произвольной длины.</param>
    /// <param name="data">Сообщение X произвольной длины.</param>
    /// <param name="expectedMac">Ожидаемая имитовставка; длина, отличная от 32 байт, даёт результат false.</param>
    /// <returns>True, если имитовставка верна.</returns>
    bool VerifyMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac);
}
