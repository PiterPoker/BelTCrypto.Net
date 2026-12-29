

namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Управляемый провайдер генерации псевдослучайных чисел в режиме счётчика
/// (brng-ctr-hbelt, СТБ 34.101.47-2017, п. 6.2). Обёртка над Core <see cref="Core.Interfaces.IBrngCtr"/>;
/// провайдер не ведёт состояния — запрет повторного использования пары (K, S) реализует сервис.
/// </summary>
public interface IManagedBrngCtrProvider : IDisposable
{
    /// <summary>
    /// Генерирует n псевдослучайных слов по 32 байта.
    /// </summary>
    /// <param name="key">Ключ K, строго 32 байта (256 бит), в маскированном виде.</param>
    /// <param name="seed">Синхропосылка S, строго 32 байта (256 бит), в маскированном виде.</param>
    /// <param name="extraData">Дополнительные данные X: пустой (тогда Xᵢ = 0³²) или ровно 32·n байт.</param>
    /// <param name="n">Количество генерируемых слов, натуральное.</param>
    /// <param name="output">Выходной буфер длиной ровно 32·n байт.</param>
    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed,
                  ReadOnlySpan<byte> extraData, int n, Span<byte> output);
}
