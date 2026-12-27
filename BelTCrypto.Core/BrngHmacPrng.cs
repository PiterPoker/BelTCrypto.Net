using System.Buffers;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритма генерации псевдослучайных чисел в режиме HMAC (brng-hmac-hbelt)
/// согласно СТБ 34.101.47-2017, п. 6.3. 2ℓ = 256 бит.
/// </summary>
internal sealed class BrngHmacPrng : IBrngHmacPrng
{
    private const int WordSize = 32; // длина слова Yᵢ (256 бит)
    private const int StackAllocThreshold = 2048;

    private readonly IBrngHmac _hmac;

    public BrngHmacPrng(IBrngHmac hmac)
    {
        _hmac = hmac ?? throw new ArgumentNullException(nameof(hmac));
    }

    public void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, int n, Span<byte> output)
    {
        // BRNG-002: n ≥ 1.
        if (n < 1)
            throw new ArgumentOutOfRangeException(nameof(n), n, "Количество слов n должно быть натуральным.");
        // BRNG-004: выход — ровно 32·n.
        if (output.Length != WordSize * n)
            throw new ArgumentException("Неверная длина выходного буфера.", nameof(output));

        // --- П. 6.3.3: Переменная r ---
        Span<byte> r = stackalloc byte[WordSize];

        byte[]? rented = null;
        // Буфер для r ‖ S выделяется один раз на весь вызов (п. 6.3.4, шаг 2.1)
        int bufLen = WordSize + seed.Length;
        Span<byte> buf = bufLen <= StackAllocThreshold
            ? stackalloc byte[StackAllocThreshold]
            : rented = ArrayPool<byte>.Shared.Rent(bufLen);
        buf = buf[..bufLen];

        try
        {
            // --- П. 6.3.4, шаг 1: r ← HMAC[h](K, S) ---
            _hmac.ComputeMac(key, seed, r);

            // --- Шаг 2: Цикл i = 1, 2, …, n ---
            for (int i = 0; i < n; i++)
            {
                // 2.1) Yᵢ ← HMAC[h](K, r ‖ S)
                r.CopyTo(buf[..WordSize]);
                seed.CopyTo(buf[WordSize..]);
                _hmac.ComputeMac(key, buf, output.Slice(i * WordSize, WordSize));

                // 2.2) r ← HMAC[h](K, r)
                _hmac.ComputeMac(key, r, r);
            }
            // --- Шаг 3: Y ← Y₁ ‖ Y₂ ‖ … ‖ Yₙ (уже записано в output) ---
        }
        finally
        {
            CryptographicOperations.ZeroMemory(r);
            CryptographicOperations.ZeroMemory(buf);
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
