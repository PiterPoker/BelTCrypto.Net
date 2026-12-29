

namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Управляемый провайдер выработки имитовставки в режиме HMAC
/// (hmac-hbelt, СТБ 34.101.47-2017, п. 6.1). Обёртка над Core <see cref="Core.Interfaces.IBrngHmac"/>.
/// </summary>
public interface IManagedBrngHmacProvider : IDisposable
{
    /// <summary>
    /// Контрактный лимит вызовов <see cref="ComputeMac"/>/<see cref="VerifyMac"/> суммарно
    /// на один экземпляр <see cref="ISecureCryptoKey"/> (2³² = 4 294 967 296).
    /// Лимит привязан к <see cref="ISecureCryptoKey.Id"/> и не сбрасывается при создании
    /// нового провайдера на том же ключе; создание нового ключа (новый Id) — новый ключевой
    /// контекст с полным лимитом. Временное соглашение до профильного стандарта.
    /// </summary>
    public const long BrngHmacCallLimit = 4294967296L;

    /// <summary>Оставшийся лимит вызовов на данном ключе (<see cref="ISecureCryptoKey.Id"/>).</summary>
    long RemainingCalls { get; }

    /// <summary>
    /// Вычисляет имитовставку Y сообщения X на ключе K (СТБ 34.101.47, п. 6.1.4).
    /// </summary>
    /// <param name="key">Ключ K длиной 0…257 байт, в маскированном виде.</param>
    /// <param name="data">Сообщение X произвольной длины.</param>
    /// <param name="mac">Выходной буфер для имитовставки Y, строго 32 байта (256 бит).</param>
    void ComputeMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, Span<byte> mac);

    /// <summary>
    /// Проверяет имитовставку сообщения сравнением в константном времени.
    /// Исключение при несовпадении значений не выбрасывается — возвращается false.
    /// </summary>
    /// <param name="key">Ключ K длиной 0…257 байт, в маскированном виде.</param>
    /// <param name="data">Сообщение X произвольной длины.</param>
    /// <param name="expectedMac">Ожидаемая имитовставка; длина, отличная от 32 байт, даёт результат false.</param>
    bool VerifyMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac);
}
