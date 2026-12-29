using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Providers;

internal sealed class ManagedBrngHmacProvider : IManagedBrngHmacProvider
{
    // Process-wide singleton: создание нового провайдера на том же ISecureCryptoKey.Id лимит не сбрасывает.
    private static readonly InMemoryBrngHmacCallTracker CallTracker = new();

    private const int MaxKeyLength = 257;

    private readonly IBrngHmac _hmacCore;
    private Guid? _trackedKeyId;
    private bool _isDisposed;

    public ManagedBrngHmacProvider(IBrngHmac hmacCore)
    {
        _hmacCore = hmacCore ?? throw new ArgumentNullException(nameof(hmacCore));
    }

    public long RemainingCalls
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            return _trackedKeyId.HasValue
                ? CallTracker.GetRemainingCalls(_trackedKeyId.Value)
                : IManagedBrngHmacProvider.BrngHmacCallLimit;
        }
    }

    public void ComputeMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, Span<byte> mac)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length > MaxKeyLength)
            throw new ArgumentException("Ключ K для hmac-hbelt должен иметь длину 0…257 байт (BRNG-NET-106).", nameof(key));
        if (mac.Length != 32)
            throw new ArgumentException("Буфер имитовставки должен быть 32 байта (256 бит) (BRNG-NET-106).", nameof(mac));

        // Атомарный захват лимита до выполнения операции (BRNG-NET-201 при исчерпании).
        CallTracker.EnsureCallAndIncrement(key.Id);
        _trackedKeyId = key.Id;

        Span<byte> keyBuf = stackalloc byte[MaxKeyLength];
        Span<byte> rawKey = keyBuf.Slice(0, key.Length);
        try
        {
            key.UnmaskInto(rawKey);
            _hmacCore.ComputeMac(rawKey, data, mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBuf);
        }
    }

    public bool VerifyMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length > MaxKeyLength)
            throw new ArgumentException("Ключ K для hmac-hbelt должен иметь длину 0…257 байт (BRNG-NET-106).", nameof(key));

        // Несовпадение длины имитовставки — результат false, без исключения.
        if (expectedMac.Length != 32)
            return false;

        CallTracker.EnsureCallAndIncrement(key.Id);
        _trackedKeyId = key.Id;

        Span<byte> keyBuf = stackalloc byte[MaxKeyLength];
        Span<byte> rawKey = keyBuf.Slice(0, key.Length);
        try
        {
            key.UnmaskInto(rawKey);
            return _hmacCore.VerifyMac(rawKey, data, expectedMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBuf);
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
    }
}
