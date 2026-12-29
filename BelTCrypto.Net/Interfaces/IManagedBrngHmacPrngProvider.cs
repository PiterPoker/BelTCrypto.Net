

namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Управляемый провайдер генерации псевдослучайных чисел в режиме HMAC
/// (brng-hmac-hbelt, СТБ 34.101.47-2017, п. 6.3). Обёртка над Core <see cref="Core.Interfaces.IBrngHmacPrng"/>;
/// провайдер не ведёт состояния — цепочка состояний реализуется сервисом.
/// </summary>
public interface IManagedBrngHmacPrngProvider : IDisposable
{
    /// <summary>
    /// Генерирует n псевдослучайных слов по 32 байта.
    /// </summary>
    /// <param name="key">Ключ K произвольной длины (включая пустой), в маскированном виде.</param>
    /// <param name="seed">Синхропосылка S произвольной длины (включая пустую), в маскированном виде.</param>
    /// <param name="n">Количество генерируемых слов, натуральное.</param>
    /// <param name="output">Выходной буфер длиной ровно 32·n байт.</param>
    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output);
}
