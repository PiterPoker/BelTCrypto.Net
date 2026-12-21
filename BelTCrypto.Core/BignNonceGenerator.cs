using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритма bign-genk — выработки детерминированного одноразового личного ключа
/// (СТБ 34.101.45-2013, п. 6.3.3). Класс не хранит изменяемого состояния между вызовами
/// и потокобезопасен. Раундовый цикл ведётся через <see cref="IBelTBlock"/> со сквозным
/// счётчиком i, чтобы после отбраковки кандидата не сбрасывать нумерацию раундов на 1.
/// </summary>
internal sealed class BignNonceGenerator : IBignNonceGenerator
{
    private const int ThetaSize = 32;
    private const int MaxStackInputBytes = 512;

    private static readonly IBelTHash SharedHash = BelTHashFactory.Create();

    private readonly IBelTHash _hash;
    private readonly IBelTBlock _block;

    /// <summary>
    /// DER-код идентификатора OID(belt-hash) = 1.2.112.0.2.0.34.101.31.81
    /// (СТБ 34.101.45-2013, Прил. А и п. 6.3.3): 06 09 2A 70 00 02 00 22 65 1F 51.
    /// </summary>
    internal static ReadOnlySpan<byte> BeltHashOidDer =>
        [0x06, 0x09, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x1F, 0x51];

    /// <summary>
    /// Создаёт генератор bign-genk с примитивами belt-hash и belt-block из фабрик ядра.
    /// </summary>
    public BignNonceGenerator()
        : this(BelTHashFactory.Create(), BelTBlockFactory.Create())
    {
    }

    /// <summary>
    /// Создаёт генератор bign-genk с заданными примитивами хэширования и блочного шифрования.
    /// </summary>
    /// <param name="hash">Алгоритм хэширования belt-hash (СТБ 34.101.31-2020, п. 7.8).</param>
    /// <param name="block">Алгоритм блочного шифрования belt-block (СТБ 34.101.31-2020, п. 7.2).</param>
    /// <exception cref="ArgumentNullException">Один из примитивов не задан.</exception>
    internal BignNonceGenerator(IBelTHash hash, IBelTBlock block)
    {
        _hash = hash ?? throw new ArgumentNullException(nameof(hash));
        _block = block ?? throw new ArgumentNullException(nameof(block));
    }

    public void Generate(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default)
        => GenerateCore(q, d, hashOidDer, hashValue, k, additionalData, enforceOrderRange: true);

    public void GenerateWithBeltHash(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default)
        => GenerateCore(q, d, BeltHashOidDer, hashValue, k, additionalData, enforceOrderRange: true);

    /// <summary>
    /// Выполняет один раунд обновления состояния r (СТБ 34.101.45-2013, п. 6.3.3, шаг 4)
    /// с явно заданным номером раунда i.
    /// </summary>
    /// <param name="state">Состояние r из n_w блоков по 16 байт (32, 48 или 64 байта).</param>
    /// <param name="theta">Ключ шифрования θ (32 байта).</param>
    /// <param name="i">Номер текущего раунда (начиная с 1).</param>
    internal void ExecuteRound(Span<byte> state, ReadOnlySpan<byte> theta, uint i)
    {
        if (state.Length is not (32 or 48 or 64))
            throw new ArgumentException(BignValidation.FormatOperandLength(state.Length), nameof(state));

        Span<byte> s = stackalloc byte[16];
        Span<byte> beltOut = stackalloc byte[16];
        Span<byte> iBlock = stackalloc byte[16];

        try
        {
            ExecuteRoundCore(state, theta, i, s, beltOut, iBlock);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(s);
            CryptographicOperations.ZeroMemory(beltOut);
            CryptographicOperations.ZeroMemory(iBlock);
        }
    }

    /// <summary>
    /// Выполняет полный цикл bign-genk (СТБ 34.101.45-2013, п. 6.3.3).
    /// При <paramref name="enforceOrderRange"/> = false пропускается проверка верхнего бита q
    /// (но сохраняются все проверки длин буферов), что позволяет модульным тестам проверять
    /// отбраковку кандидатов на уменьшенном тестовом порядке q.
    /// </summary>
    internal void GenerateCore(
        ReadOnlySpan<byte> q, ReadOnlySpan<byte> d, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, Span<byte> k,
        ReadOnlySpan<byte> additionalData = default,
        bool enforceOrderRange = true)
    {
        // Валидация входов (СТБ 34.101.45-2013, п. 6.3.3; простота q в bign-genk не проверяется)
        int n = q.Length switch
        {
            32 or 48 or 64 => q.Length,
            _ => throw new ArgumentException(BignValidation.Genk003InvalidOrder, nameof(q))
        };
        int nW = n / 16;

        if (enforceOrderRange && !BignValidation.HasTopBit(q))
            throw new ArgumentException(BignValidation.Genk003InvalidOrder, nameof(q));
        if (d.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(d));
        if (BignValidation.IsZero(d) || BignValidation.CompareLittleEndian(d, q) >= 0)
            throw new ArgumentException(BignValidation.Key001InvalidPrivateKey, nameof(d));
        if (hashOidDer.IsEmpty)
            throw new ArgumentException(BignValidation.Genk002EmptyHashOid, nameof(hashOidDer));
        if (hashValue.Length != n)
            throw new ArgumentException(BignValidation.Genk001InvalidHashLength, nameof(hashValue));
        if (k.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(k));

        Span<byte> theta = stackalloc byte[ThetaSize];
        Span<byte> state = stackalloc byte[n];
        Span<byte> s = stackalloc byte[16];
        Span<byte> beltOut = stackalloc byte[16];
        Span<byte> iBlock = stackalloc byte[16];

        try
        {
            // Шаг 2 п. 6.3.3: θ ← belt-hash(OID(h) ‖ ⟨d⟩_{2l} ‖ t)
            ComputeTheta(_hash, d, hashOidDer, additionalData, theta);

            // Шаг 3 п. 6.3.3: r ← H, i ← 1
            hashValue.CopyTo(state);
            uint i = 1;
            uint cycleRounds = (uint)(2 * nW);

            while (true)
            {
                // Шаг 4 п. 6.3.3
                ExecuteRoundCore(state, theta, i, s, beltOut, iBlock);

                // Шаг 4.6: проверка кандидата выполняется только после полного цикла из 2·n_w раундов
                if (i % cycleRounds == 0 && IsValidCandidate(state, q))
                {
                    // Шаг 5 п. 6.3.3: k ← r̄
                    state.CopyTo(k);
                    return;
                }

                // При отбраковке счётчик раундов продолжается сквозным образом
                i = unchecked(i + 1);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(theta);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(s);
            CryptographicOperations.ZeroMemory(beltOut);
            CryptographicOperations.ZeroMemory(iBlock);
        }
    }

    /// <summary>
    /// Проверяет условие принятия кандидата 0 &lt; r̄ &lt; q (СТБ 34.101.45-2013, п. 6.3.3, шаг 4.6).
    /// </summary>
    internal static bool IsValidCandidate(ReadOnlySpan<byte> candidate, ReadOnlySpan<byte> q)
        => !BignValidation.IsZero(candidate) && BignValidation.CompareLittleEndian(candidate, q) < 0;

    /// <summary>
    /// Вычисляет ключ θ = belt-hash(OID(h) ‖ ⟨d⟩_{2l} ‖ t) (СТБ 34.101.45-2013, п. 6.3.3, шаг 2).
    /// Входная строка собирается на стеке при длине до 512 байт включительно; при большей длине
    /// используется аренда из <see cref="ArrayPool{T}"/>, и весь арендованный массив затирается
    /// перед возвратом в пул.
    /// </summary>
    internal static void ComputeTheta(
        ReadOnlySpan<byte> d, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> additionalData, Span<byte> theta)
        => ComputeTheta(SharedHash, d, hashOidDer, additionalData, theta);

    private static void ComputeTheta(
        IBelTHash hash,
        ReadOnlySpan<byte> d, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> additionalData, Span<byte> theta)
    {
        if (theta.Length != ThetaSize)
            throw new ArgumentException("Выходной буфер θ должен быть 32 байта (256 бит).", nameof(theta));

        int totalLength = checked(hashOidDer.Length + d.Length + additionalData.Length);
        byte[]? rented = null;
        Span<byte> input = totalLength <= MaxStackInputBytes
            ? stackalloc byte[totalLength]
            : rented = ArrayPool<byte>.Shared.Rent(totalLength);

        try
        {
            hashOidDer.CopyTo(input);
            d.CopyTo(input[hashOidDer.Length..]);
            additionalData.CopyTo(input[(hashOidDer.Length + d.Length)..]);
            hash.ComputeHash(input[..totalLength], theta);
        }
        finally
        {
            if (rented is not null)
            {
                CryptographicOperations.ZeroMemory(rented);
                ArrayPool<byte>.Shared.Return(rented);
            }
            else
            {
                CryptographicOperations.ZeroMemory(input);
            }
        }
    }

    private void ExecuteRoundCore(
        Span<byte> state, ReadOnlySpan<byte> theta, uint i,
        Span<byte> s, Span<byte> beltOut, Span<byte> iBlock)
    {
        int nW = state.Length / 16;

        // Шаги 4.1–4.3 п. 6.3.3: s ← r_1 ⊕ … ⊕ r_{n_w−1}; r_j ← r_{j+1}
        s.Clear();
        for (int j = 0; j < nW - 1; j++)
            BelTMath.GfBlock.Xor(s, state.Slice(j * 16, 16));

        for (int j = 0; j < nW - 2; j++)
            state.Slice((j + 1) * 16, 16).CopyTo(state.Slice(j * 16, 16));

        // Шаг 4.4 п. 6.3.3: r_{n_w−1} ← belt-block(s, θ) ⊕ r_{n_w} ⊕ ⟨i⟩_{128}
        _block.Encrypt(s, theta, beltOut);

        iBlock.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(iBlock, i);

        Span<byte> rLast = state.Slice((nW - 1) * 16, 16);
        Span<byte> rPrev = state.Slice((nW - 2) * 16, 16);
        rLast.CopyTo(rPrev);
        BelTMath.GfBlock.Xor(rPrev, beltOut);
        BelTMath.GfBlock.Xor(rPrev, iBlock);

        // Шаг 4.5 п. 6.3.3: r_{n_w} ← s
        s.CopyTo(rLast);
    }
}
