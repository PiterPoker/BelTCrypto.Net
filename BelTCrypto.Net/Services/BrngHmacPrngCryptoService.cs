using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Services;

/// <summary>
/// Сервис генерации псевдослучайных чисел в режиме HMAC (brng-hmac-hbelt, СТБ 34.101.47-2017, п. 6.3)
/// с цепочкой состояний: последний 32-байтный блок выхода каждой генерации становится новой
/// синхропосылкой следующей (п. 6.3 стандарта). <c>Reseed</c> обновляет состояние новой синхропосылкой.
/// Состояние хранится в pinned-массиве и обнуляется при <see cref="Dispose"/>.
/// Конкурентные вызовы безопасно сериализуются; создание — через <c>BrngServiceFactory</c>.
/// </summary>
public sealed class BrngHmacPrngCryptoService : IDisposable
{
    public event Action<uint>? OnReseeded;

    private const int MaxKeyLength = 257;

    private readonly IBrngHmacPrng _prngCore;
    private readonly object _sync = new();

    // Внутренний HMAC-стан (32 байта) — pinned, обнуляется в Dispose.
    private readonly byte[] _state = GC.AllocateArray<byte>(32, pinned: true);
    private bool _hasState;

    private uint _reseedMarker;
    private bool _isDisposed;

    internal BrngHmacPrngCryptoService(IBrngHmacPrng prngCore)
    {
        _prngCore = prngCore ?? throw new ArgumentNullException(nameof(prngCore));
    }

    /// <summary>
    /// Генерирует n псевдослучайных слов по 32 байта. При первом вызове синхропосылкой служит
    /// поданный <paramref name="seed"/>; при последующих — внутреннее состояние цепочки.
    /// </summary>
    public void Generate(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(seed);
        ValidateLengths(key, seed, n, output);

        lock (_sync)
        {
            Span<byte> keyBuf = stackalloc byte[MaxKeyLength];
            Span<byte> seedBuf = stackalloc byte[MaxKeyLength];
            try
            {
                key.UnmaskInto(keyBuf.Slice(0, key.Length));

                int seedLength;
                if (_hasState)
                {
                    _state.CopyTo(seedBuf);
                    seedLength = 32;
                }
                else
                {
                    seed.UnmaskInto(seedBuf.Slice(0, seed.Length));
                    seedLength = seed.Length;
                }

                _prngCore.Generate(keyBuf.Slice(0, key.Length), seedBuf.Slice(0, seedLength), n, output);

                // Цепочка: последний 32-байтный блок выхода — новое состояние.
                output.Slice(output.Length - 32, 32).CopyTo(_state);
                _hasState = true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBuf);
                CryptographicOperations.ZeroMemory(seedBuf);
            }
        }
    }

    /// <summary>
    /// Обновление состояния новой синхропосылкой: стан выводится через Core-генерацию
    /// с ключом <paramref name="newSeed"/> и пустой синхропосылкой; маркер инкрементируется
    /// и доставляется через <see cref="OnReseeded"/>.
    /// </summary>
    public void Reseed(ISecureCryptoKey newSeed)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(newSeed);
        if (newSeed.Length > MaxKeyLength)
            throw new ArgumentException("Синхропосылка S для brng-hmac должна иметь длину 0…257 байт (BRNG-NET-106).", nameof(newSeed));

        lock (_sync)
        {
            Span<byte> seedBuf = stackalloc byte[MaxKeyLength];
            Span<byte> freshState = stackalloc byte[32];
            try
            {
                newSeed.UnmaskInto(seedBuf.Slice(0, newSeed.Length));
                _prngCore.Generate(seedBuf.Slice(0, newSeed.Length), ReadOnlySpan<byte>.Empty, 1, freshState);
                freshState.CopyTo(_state);
                _hasState = true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seedBuf);
                CryptographicOperations.ZeroMemory(freshState);
            }

            unchecked { _reseedMarker++; }
            OnReseeded?.Invoke(_reseedMarker);
        }
    }

    private static void ValidateLengths(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output)
    {
        if (key.Length > MaxKeyLength)
            throw new ArgumentException("Ключ K для brng-hmac должен иметь длину 0…257 байт (BRNG-NET-106).", nameof(key));
        if (seed.Length > MaxKeyLength)
            throw new ArgumentException("Синхропосылка S для brng-hmac должна иметь длину 0…257 байт (BRNG-NET-106).", nameof(seed));
        if (n <= 0)
            throw new ArgumentException("Количество слов n должно быть натуральным (BRNG-NET-106).", nameof(n));
        if (output.Length != 32 * n)
            throw new ArgumentException("Выходной буфер должен иметь длину ровно 32·n байт (BRNG-NET-106).", nameof(output));
    }

    public void Dispose()
    {
        if (_isDisposed) return;
        CryptographicOperations.ZeroMemory(_state);
        _isDisposed = true;
    }
}
