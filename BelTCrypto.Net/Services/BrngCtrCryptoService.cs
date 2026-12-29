using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Services;

/// <summary>
/// Сервис генерации псевдослучайных чисел в режиме счётчика (brng-ctr-hbelt, СТБ 34.101.47-2017, п. 6.2)
/// с контролем повторного использования пары (K, S) и автоматической ротацией синхропосылки.
/// Конкурентные вызовы безопасно сериализуются; создание — через <c>BrngServiceFactory</c>.
/// </summary>
public sealed class BrngCtrCryptoService : IDisposable
{
    public event Action<uint>? OnRotated;

    private readonly IBrngCtr _ctrCore;
    private readonly object _sync = new();

    // Признак текущей пары (K, S): по ISecureCryptoKey.Id обоих ключей.
    private Guid _keyId;
    private Guid _seedId;
    private bool _hasPair;
    private bool _pairConsumed;

    // Внутренняя синхропосылка, сгенерированная сервисом при автоматической ротации.
    private ISecureCryptoKey? _internalSeed;

    private uint _rotationMarker;
    private bool _isDisposed;

    internal BrngCtrCryptoService(IBrngCtr ctrCore)
    {
        _ctrCore = ctrCore ?? throw new ArgumentNullException(nameof(ctrCore));
    }

    /// <summary>
    /// Генерирует n псевдослучайных слов по 32 байта.
    /// Пара (K, S) используется ровно один раз: повторный вызов на той же паре без reseeding
    /// выбрасывает <see cref="CryptographicException"/> (BRNG-NET-202), либо при
    /// <paramref name="autoRotate"/> = true сервис сам генерирует новую синхропосылку.
    /// </summary>
    public void Generate(ISecureCryptoKey key, ISecureCryptoKey seed,
                         ReadOnlySpan<byte> extraData, int n, Span<byte> output, bool autoRotate = true)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(seed);

        lock (_sync)
        {
            ISecureCryptoKey effectiveSeed = seed;

            if (_hasPair && _keyId == key.Id && _seedId == seed.Id && _pairConsumed)
            {
                if (!autoRotate)
                {
                    throw new CryptographicException(
                        "Повторная генерация PRNG-CTR на неизменённой паре (K, S) (BRNG-NET-202). Требуется reseeding.");
                }
                effectiveSeed = RotateInternal();
            }
            else if (!_hasPair || _keyId != key.Id || _seedId != seed.Id)
            {
                _keyId = key.Id;
                _seedId = seed.Id;
                _hasPair = true;
            }

            GenerateCore(key, effectiveSeed, extraData, n, output);
            _pairConsumed = true;
        }
    }

    /// <summary>
    /// Внешний reseeding: новая синхропосылка; пара считается неиспользованной,
    /// маркер ротации инкрементируется и доставляется через <see cref="OnRotated"/>.
    /// </summary>
    public void Reseed(ISecureCryptoKey newSeed)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(newSeed);
        if (newSeed.Length != 32)
            throw new ArgumentException("Синхропосылка S для brng-ctr должна быть 32 байта (256 бит) (BRNG-NET-106).", nameof(newSeed));

        lock (_sync)
        {
            _seedId = newSeed.Id;
            _pairConsumed = false;
            _hasPair = true;
            unchecked { _rotationMarker++; }
            OnRotated?.Invoke(_rotationMarker);
        }
    }

    private ISecureCryptoKey RotateInternal()
    {
        Span<byte> newSeedMaterial = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(newSeedMaterial);
            _internalSeed?.Dispose();
            _internalSeed = SecureCryptoKeyFactory.Create(newSeedMaterial);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newSeedMaterial);
        }

        _seedId = _internalSeed.Id;
        unchecked { _rotationMarker++; }
        OnRotated?.Invoke(_rotationMarker);
        return _internalSeed;
    }

    private void GenerateCore(ISecureCryptoKey key, ISecureCryptoKey seed,
                              ReadOnlySpan<byte> extraData, int n, Span<byte> output)
    {
        if (key.Length != 32)
            throw new ArgumentException("Ключ K для brng-ctr должен быть 32 байта (256 бит) (BRNG-NET-106).", nameof(key));
        if (seed.Length != 32)
            throw new ArgumentException("Синхропосылка S для brng-ctr должна быть 32 байта (256 бит) (BRNG-NET-106).", nameof(seed));
        if (n <= 0)
            throw new ArgumentException("Количество слов n должно быть натуральным (BRNG-NET-106).", nameof(n));
        if (!extraData.IsEmpty && extraData.Length != 32 * n)
            throw new ArgumentException("Дополнительные данные X должны быть пустыми или иметь длину ровно 32·n байт (BRNG-NET-106).", nameof(extraData));
        if (output.Length != 32 * n)
            throw new ArgumentException("Выходной буфер должен иметь длину ровно 32·n байт (BRNG-NET-106).", nameof(output));

        Span<byte> rawKey = stackalloc byte[32];
        Span<byte> rawSeed = stackalloc byte[32];
        try
        {
            key.UnmaskInto(rawKey);
            seed.UnmaskInto(rawSeed);
            _ctrCore.Generate(rawKey, rawSeed, extraData, n, output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
            CryptographicOperations.ZeroMemory(rawSeed);
        }
    }

    public void Dispose()
    {
        if (_isDisposed) return;
        _internalSeed?.Dispose();
        _isDisposed = true;
    }
}
