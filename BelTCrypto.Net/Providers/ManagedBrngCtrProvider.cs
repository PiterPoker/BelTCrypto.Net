using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Providers;

internal sealed class ManagedBrngCtrProvider : IManagedBrngCtrProvider
{
    private readonly IBrngCtr _ctrCore;
    private bool _isDisposed;

    public ManagedBrngCtrProvider(IBrngCtr ctrCore)
    {
        _ctrCore = ctrCore ?? throw new ArgumentNullException(nameof(ctrCore));
    }

    public void Generate(ISecureCryptoKey key, ISecureCryptoKey seed,
                         ReadOnlySpan<byte> extraData, int n, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(seed);

        // Валидация по sa §6 (BRNG-NET-106): ключ и синхропосылка — строго 32 байта.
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

        // Размаскировка обоих ключей — только в буферы стека, обнуление в finally.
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
        _isDisposed = true;
    }
}
