using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Providers;

internal sealed class ManagedBrngHmacPrngProvider : IManagedBrngHmacPrngProvider
{
    // Максимальная длина ключа/синхропосылки brng-hmac-hbelt — 257 байт (BRNG-NET-106).
    private const int MaxKeyLength = 257;

    private readonly IBrngHmacPrng _prngCore;
    private bool _isDisposed;

    public ManagedBrngHmacPrngProvider(IBrngHmacPrng prngCore)
    {
        _prngCore = prngCore ?? throw new ArgumentNullException(nameof(prngCore));
    }

    public void Generate(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(seed);

        if (key.Length > MaxKeyLength)
            throw new ArgumentException("Ключ K для brng-hmac должен иметь длину 0…257 байт (BRNG-NET-106).", nameof(key));
        if (seed.Length > MaxKeyLength)
            throw new ArgumentException("Синхропосылка S для brng-hmac должна иметь длину 0…257 байт (BRNG-NET-106).", nameof(seed));
        if (n <= 0)
            throw new ArgumentException("Количество слов n должно быть натуральным (BRNG-NET-106).", nameof(n));
        if (output.Length != 32 * n)
            throw new ArgumentException("Выходной буфер должен иметь длину ровно 32·n байт (BRNG-NET-106).", nameof(output));

        // Фиксированный stackalloc-буфер максимального размера, срез под фактическую длину —
        // аллокаций в куче нет even для ключей переменной длины.
        Span<byte> keyBuf = stackalloc byte[MaxKeyLength];
        Span<byte> seedBuf = stackalloc byte[MaxKeyLength];
        Span<byte> rawKey = keyBuf.Slice(0, key.Length);
        Span<byte> rawSeed = seedBuf.Slice(0, seed.Length);
        try
        {
            key.UnmaskInto(rawKey);
            seed.UnmaskInto(rawSeed);
            _prngCore.Generate(rawKey, rawSeed, n, output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBuf);
            CryptographicOperations.ZeroMemory(seedBuf);
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
    }
}
