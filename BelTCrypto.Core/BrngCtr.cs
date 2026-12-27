using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритма генерации псевдослучайных чисел в режиме счётчика (brng-ctr-hbelt)
/// согласно СТБ 34.101.47-2017, п. 6.2. 2ℓ = 256 бит.
/// </summary>
internal sealed class BrngCtr : IBrngCtr
{
    private const int KeySize = 32;   // 2ℓ = 256 бит (п. 6.2.2)
    private const int WordSize = 32;  // длина слова Yᵢ (256 бит)
    private const int HashInputSize = KeySize + WordSize + WordSize + WordSize; // K ‖ s ‖ Xᵢ ‖ r = 128 байт

    private readonly IBelTHash _hash;

    public BrngCtr(IBelTHash hash)
    {
        _hash = hash ?? throw new ArgumentNullException(nameof(hash));
    }

    public void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> extraData,
                         int n, Span<byte> output)
    {
        // BRNG-001: ключ и синхропосылка — строго 256 бит.
        if (key.Length != KeySize)
            throw new ArgumentException("Ключ — 256 бит.", nameof(key));
        if (seed.Length != KeySize)
            throw new ArgumentException("Синхропосылка — 256 бит.", nameof(seed));
        // BRNG-002: n ≥ 1.
        if (n < 1)
            throw new ArgumentOutOfRangeException(nameof(n), n, "Количество слов n должно быть натуральным.");
        // BRNG-003: дополнительные данные — пустые или ровно 32·n.
        if (!extraData.IsEmpty && extraData.Length != WordSize * n)
            throw new ArgumentException("Длина дополнительных данных должна быть 0 или 32·n байт.", nameof(extraData));
        // BRNG-004: выход — ровно 32·n.
        if (output.Length != WordSize * n)
            throw new ArgumentException("Неверная длина выходного буфера.", nameof(output));

        // --- П. 6.2.3: Переменные s, r (r уничтожается после использования) ---
        Span<byte> s = stackalloc byte[WordSize];
        Span<byte> r = stackalloc byte[WordSize];
        Span<byte> input = stackalloc byte[HashInputSize];

        try
        {
            // --- П. 6.2.4, шаг 1: s ← S ---
            seed.CopyTo(s);
            // --- Шаг 2: r ← S ⊕ 1^(2ℓ) ---
            for (int i = 0; i < WordSize; i++)
                r[i] = (byte)(seed[i] ^ 0xFF);

            key.CopyTo(input[..KeySize]);

            // --- Шаг 3: Цикл i = 1, 2, …, n ---
            for (int i = 0; i < n; i++)
            {
                Span<byte> xiSlot = input.Slice(KeySize + WordSize, WordSize);
                if (extraData.IsEmpty)
                    xiSlot.Clear(); // По умолчанию Xᵢ = 0^(2ℓ) (п. 6.2.2)
                else
                    extraData.Slice(i * WordSize, WordSize).CopyTo(xiSlot);

                // 3.1) Yᵢ ← h(K ‖ s ‖ Xᵢ ‖ r)
                s.CopyTo(input.Slice(KeySize, WordSize));
                r.CopyTo(input.Slice(KeySize + WordSize + WordSize, WordSize));
                Span<byte> yi = output.Slice(i * WordSize, WordSize);
                _hash.ComputeHash(input, yi);

                // 3.2) s ← s ⊞ ⟨1⟩_(2ℓ) — инкремент 256-битного little-endian слова
                for (int j = 0; j < WordSize; j++)
                {
                    if (++s[j] != 0)
                        break;
                }

                // 3.3) r ← r ⊕ Yᵢ
                for (int j = 0; j < WordSize; j++)
                    r[j] ^= yi[j];
            }
            // --- Шаг 4: Y ← Y₁ ‖ Y₂ ‖ … ‖ Yₙ (уже записано в output) ---
        }
        finally
        {
            CryptographicOperations.ZeroMemory(s);
            CryptographicOperations.ZeroMemory(r);
            CryptographicOperations.ZeroMemory(input);
        }
    }
}
