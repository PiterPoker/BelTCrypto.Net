using System.Buffers;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритма выработки имитовставки в режиме HMAC (hmac-hbelt)
/// согласно СТБ 34.101.47-2017, п. 6.1. Длина блока b = 256 бит, 2ℓ = 256 бит.
/// </summary>
internal sealed class BrngHmac : IBrngHmac
{
    private const int BlockSize = 32;   // b = 256 бит (п. 6.1.1)
    private const int MacSize = 32;     // 2ℓ = 256 бит
    private const int StackAllocThreshold = 2048;

    private readonly IBelTHash _hash;

    public BrngHmac(IBelTHash hash)
    {
        _hash = hash ?? throw new ArgumentNullException(nameof(hash));
    }

    public void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac)
    {
        if (mac.Length != MacSize)
            throw new ArgumentException("Имитовставка — 32 байта (256 бит).", nameof(mac));

        // --- П. 6.1.3: Переменная t (уничтожается после использования) ---
        Span<byte> t = stackalloc byte[BlockSize];
        // t ⊕ ipad, t ⊕ opad (п. 6.1.3, ipad = 0x36…, opad = 0x5C…)
        Span<byte> ti = stackalloc byte[BlockSize];
        Span<byte> to = stackalloc byte[BlockSize];
        Span<byte> y = stackalloc byte[MacSize];

        byte[]? rented1 = null;
        byte[]? rented2 = null;

        try
        {
            // --- П. 6.1.4, шаг 1: Развёртывание ключа ---
            t.Clear();
            if (key.Length <= BlockSize)
            {
                // t ← K ‖ 0^(b−|K|)
                key.CopyTo(t);
            }
            else
            {
                // t ← h(K) ‖ 0^(b−2ℓ)
                _hash.ComputeHash(key, t[..MacSize]);
            }

            for (int i = 0; i < BlockSize; i++)
            {
                ti[i] = (byte)(t[i] ^ 0x36);
                to[i] = (byte)(t[i] ^ 0x5C);
            }

            // --- Шаг 2: Y ← h((t ⊕ ipad) ‖ X) ---
            int len1 = BlockSize + data.Length;
            Span<byte> buf1 = len1 <= StackAllocThreshold
                ? stackalloc byte[StackAllocThreshold]
                : rented1 = ArrayPool<byte>.Shared.Rent(len1);
            buf1 = buf1[..len1];
            ti.CopyTo(buf1[..BlockSize]);
            data.CopyTo(buf1[BlockSize..]);
            _hash.ComputeHash(buf1, y);

            // --- Шаг 3: Y ← h((t ⊕ opad) ‖ Y) ---
            int len2 = BlockSize + MacSize;
            Span<byte> buf2 = len2 <= StackAllocThreshold
                ? stackalloc byte[StackAllocThreshold]
                : rented2 = ArrayPool<byte>.Shared.Rent(len2);
            buf2 = buf2[..len2];
            to.CopyTo(buf2[..BlockSize]);
            y.CopyTo(buf2[BlockSize..]);

            // --- Шаг 4: Возвратить Y ---
            _hash.ComputeHash(buf2, mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(t);
            CryptographicOperations.ZeroMemory(ti);
            CryptographicOperations.ZeroMemory(to);
            CryptographicOperations.ZeroMemory(y);
            if (rented1 is not null)
            {
                CryptographicOperations.ZeroMemory(rented1);
                ArrayPool<byte>.Shared.Return(rented1);
            }
            if (rented2 is not null)
            {
                CryptographicOperations.ZeroMemory(rented2);
                ArrayPool<byte>.Shared.Return(rented2);
            }
        }
    }

    public bool VerifyMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
    {
        // BRNG-014: длина, отличная от 32 байт, — false, не исключение.
        if (expectedMac.Length != MacSize)
            return false;

        Span<byte> mac = stackalloc byte[MacSize];
        try
        {
            ComputeMac(key, data, mac);
            return CryptographicOperations.FixedTimeEquals(mac, expectedMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
    }
}
