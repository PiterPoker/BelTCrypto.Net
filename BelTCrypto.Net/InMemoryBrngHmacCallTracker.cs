using System.Collections.Concurrent;
using System.Security.Cryptography;

using BelTCrypto.Net.Interfaces;
namespace BelTCrypto.Net;

/// <summary>
/// In-memory учёт контрактного лимита вызовов brng-hmac (2³² вызовов на ключ).
/// Состояние хранится по <c>ISecureCryptoKey.Id</c>, поэтому создание нового провайдера
/// на том же ключе лимит не сбрасывает. Атомарность — через <see cref="ConcurrentDictionary{TKey,TValue}"/>.
/// </summary>
internal sealed class InMemoryBrngHmacCallTracker
{
    private readonly ConcurrentDictionary<Guid, long> _callCounters = new();

    public long GetRemainingCalls(Guid keyId)
    {
        if (_callCounters.TryGetValue(keyId, out long used))
            return Math.Max(0, IManagedBrngHmacProvider.BrngHmacCallLimit - used);
        return IManagedBrngHmacProvider.BrngHmacCallLimit;
    }

    /// <summary>
    /// Атомарно захватывает один вызов: декрементирует лимит до выполнения операции.
    /// При исчерпании лимита выбрасывает <see cref="CryptographicException"/> (BRNG-NET-201).
    /// </summary>
    public void EnsureCallAndIncrement(Guid keyId)
    {
        long current = _callCounters.AddOrUpdate(keyId, 1L, (_, existing) => existing + 1L);

        if (current > IManagedBrngHmacProvider.BrngHmacCallLimit)
        {
            throw new CryptographicException(
                $"Исчерпан контрактный лимит вызовов HMAC на ключе (BRNG-NET-201). " +
                $"Лимит: {IManagedBrngHmacProvider.BrngHmacCallLimit}, попытка: {current}. " +
                $"Требуется создание нового ключа.");
        }
    }
}
