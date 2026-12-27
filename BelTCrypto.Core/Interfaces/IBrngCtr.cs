namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс алгоритма генерации псевдослучайных чисел в режиме счётчика
/// (СТБ 34.101.47-2017, п. 6.2, brng-ctr-hbelt).
/// </summary>
public interface IBrngCtr
{
    /// <summary>
    /// Генерирует n псевдослучайных слов Y = Y₁∥…∥Yₙ по 32 байта (СТБ 34.101.47, п. 6.2.4).
    /// </summary>
    /// <param name="key">Ключ K, строго 32 байта (256 бит).</param>
    /// <param name="seed">Синхропосылка S, строго 32 байта (256 бит).</param>
    /// <param name="extraData">Дополнительные данные X = X₁∥…∥Xₙ: пустой (тогда Xᵢ = 0³²) или ровно 32·n байт.</param>
    /// <param name="n">Количество генерируемых слов, натуральное.</param>
    /// <param name="output">Выходной буфер длиной ровно 32·n байт.</param>
    void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> extraData,
                  int n, Span<byte> output);
}
