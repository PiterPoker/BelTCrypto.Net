namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс алгоритма генерации псевдослучайных чисел в режиме HMAC
/// (СТБ 34.101.47-2017, п. 6.3, brng-hmac-hbelt).
/// </summary>
public interface IBrngHmacPrng
{
    /// <summary>
    /// Генерирует n псевдослучайных слов Y = Y₁∥…∥Yₙ по 32 байта (СТБ 34.101.47, п. 6.3.4).
    /// </summary>
    /// <param name="key">Ключ K произвольной длины (включая пустой).</param>
    /// <param name="seed">Синхропосылка S произвольной длины (включая пустую).</param>
    /// <param name="n">Количество генерируемых слов, натуральное.</param>
    /// <param name="output">Выходной буфер длиной ровно 32·n байт.</param>
    void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, int n, Span<byte> output);
}
