using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритмов bign-genec (СТБ 34.101.45-2013, п. 6.1.3) и bign-valec (п. 6.1.4).
/// Класс не хранит изменяемого состояния и потокобезопасен.
/// </summary>
internal sealed class BignEcParametersService : IBignEcParametersService
{
    /// <summary>Число проверок стойкости к атаке MOV: p^m mod q ≠ 1 для m = 1..50 (п. 6.1.3, шаг 7).</summary>
    private const int MovMaxExponent = 50;

    public BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        BignPointCountHandler pointCounter,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default)
    {
        int operandBytes = ValidateGenerationInputs(level, p, a, seed);
        if (pointCounter is null)
            throw new ArgumentNullException(nameof(pointCounter), BignValidation.Ec005NullPointCounter);

        return GenerateCore(level, operandBytes, p, a, seed, default, pointCounter, onSeedRejected, cancellationToken);
    }

    public BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        ReadOnlySpan<byte> knownOrder,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default)
    {
        int operandBytes = ValidateGenerationInputs(level, p, a, seed);
        if (knownOrder.Length != operandBytes)
            throw new ArgumentException(BignValidation.FormatOperandLength(operandBytes), nameof(knownOrder));

        return GenerateCore(level, operandBytes, p, a, seed, knownOrder, null, onSeedRejected, cancellationToken);
    }

    public bool Validate(BignCurveParameters parameters) => ValidateParameters(parameters);

    /// <summary>
    /// Статическая точка входа bign-valec для подключения самопроверки
    /// <c>BignCurveRegistry.SelfCheckValidator = BignEcParametersService.ValidateParameters</c>.
    /// </summary>
    /// <exception cref="ArgumentNullException">Параметры не заданы.</exception>
    /// <exception cref="ArgumentException">Нарушены длины буферов параметров (ARG-001, EC-004).</exception>
    internal static bool ValidateParameters(BignCurveParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        // Проверка структурной согласованности длин до вычислений (ARG-001 / EC-004)
        int n = parameters.OperandBytes;
        if (BignValidation.GetOperandBytes(parameters.Level) != n ||
            parameters.P.Length != n || parameters.A.Length != n || parameters.B.Length != n ||
            parameters.Gx.Length != n || parameters.Gy.Length != n || parameters.Q.Length != n)
        {
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(parameters));
        }

        if (parameters.Seed.Length != 8)
            throw new ArgumentException(BignValidation.Ec004InvalidSeedLength, nameof(parameters));

        ReadOnlySpan<byte> p = parameters.P;
        ReadOnlySpan<byte> a = parameters.A;
        ReadOnlySpan<byte> b = parameters.B;
        ReadOnlySpan<byte> q = parameters.Q;

        // Шаги 1–2: минимальное l с p < 2^(2l) принадлежит {128, 192, 256} и 2^(2l-1) < p, q < 2^(2l)
        if (!BignValidation.HasTopBit(p) || !BignValidation.HasTopBit(q))
            return false;

        BigInteger pBig = BignMath.FromLittleEndian(p);
        BigInteger qBig = BignMath.FromLittleEndian(q);
        BigInteger aBig = BignMath.FromLittleEndian(a);
        BigInteger bBig = BignMath.FromLittleEndian(b);

        if (aBig.IsZero || aBig >= pBig || bBig.IsZero || bBig >= pBig)
            return false;

        if ((pBig & 3) != 3 || !BignMath.IsProbablePrime(pBig))
            return false;

        if (!IsValidGroupOrder(pBig, qBig))
            return false;

        Span<byte> t = stackalloc byte[2 * n];
        Span<byte> hashInput = stackalloc byte[2 * n + 8];
        Span<byte> nextSeed = stackalloc byte[8];
        Span<byte> bWide = stackalloc byte[64];
        Span<byte> expectedB = stackalloc byte[n];
        Span<byte> expectedGy = stackalloc byte[n];
        Span<byte> qx = stackalloc byte[n];
        Span<byte> qy = stackalloc byte[n];

        try
        {
            // Шаги 3–4: вычисление t, B и b' = B̄ mod p, сравнение b ≡ b' (mod p)
            p.CopyTo(t);
            a.CopyTo(t[n..]);
            t.CopyTo(hashInput);
            parameters.Seed.CopyTo(hashInput[(2 * n)..]);

            IBelTHash hash = BelTHashFactory.Create();
            hash.ComputeHash(hashInput, bWide[..32]);

            parameters.Seed.CopyTo(nextSeed);
            BignValidation.AddOneLe64(nextSeed);
            nextSeed.CopyTo(hashInput[(2 * n)..]);
            hash.ComputeHash(hashInput, bWide[32..]);

            IBignField field = BignFieldFactory.Create(p);
            field.Reduce(bWide, expectedB);
            if (!expectedB.SequenceEqual(b))
                return false;

            BignCurveContext context;
            try
            {
                // Построение контекста проверяет ненулевой дискриминант 4a³ + 27b² ≢ 0 (mod p)
                context = BignCurveContext.GetOrCreate(parameters);
            }
            catch (ArgumentException)
            {
                return false;
            }

            // Шаг 5: b > 0 (проверено выше) и символ Лежандра (b/p) = 1
            if (!context.Field.IsQuadraticResidue(b))
                return false;

            // Базовая точка G = (0, b^((p+1)/4) mod p): принимается только канонический корень
            if (!context.Field.Sqrt(b, expectedGy) || !expectedGy.SequenceEqual(parameters.Gy))
                return false;

            if (!BignValidation.IsZero(parameters.Gx))
                return false;

            // Проверка q·G = O
            context.Curve.MultiplyScalar(q, parameters.Gx, parameters.Gy, false, qx, qy, out bool infinity);
            if (!infinity)
                return false;

            // Шаг 6: «ДА»
            return true;
        }
        catch (ArgumentException)
        {
            // Любые математические несоответствия ядра дают «НЕТ», а не исключение
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(t);
            CryptographicOperations.ZeroMemory(hashInput);
            CryptographicOperations.ZeroMemory(nextSeed);
            CryptographicOperations.ZeroMemory(bWide);
            CryptographicOperations.ZeroMemory(expectedB);
            CryptographicOperations.ZeroMemory(expectedGy);
            CryptographicOperations.ZeroMemory(qx);
            CryptographicOperations.ZeroMemory(qy);
        }
    }

    private static int ValidateGenerationInputs(int level, ReadOnlySpan<byte> p, ReadOnlySpan<byte> a, ReadOnlySpan<byte> seed)
    {
        int n = BignValidation.GetOperandBytes(level);

        if (p.Length != n || !BignValidation.HasTopBit(p) ||
            (p[0] & 0x03) != 0x03 || !BignMath.IsProbablePrime(BignMath.FromLittleEndian(p)))
        {
            throw new ArgumentException(BignValidation.Ec002InvalidModulus, nameof(p));
        }

        if (a.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(a));

        if (BignValidation.IsZero(a) || BignValidation.CompareLittleEndian(a, p) >= 0)
            throw new ArgumentException(BignValidation.Ec003InvalidCoefficientA, nameof(a));

        if (seed.Length != 8)
            throw new ArgumentException(BignValidation.Ec004InvalidSeedLength, nameof(seed));

        return n;
    }

    private static BignCurveParameters GenerateCore(
        int level,
        int operandBytes,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        ReadOnlySpan<byte> knownOrder,
        BignPointCountHandler? pointCounter,
        BignSeedRejectedHandler? onSeedRejected,
        CancellationToken cancellationToken)
    {
        IBelTHash hash = BelTHashFactory.Create();
        IBignField field = BignFieldFactory.Create(p);

        // Все stackalloc-буферы выделяются один раз до цикла перебора seed
        Span<byte> currentSeed = stackalloc byte[8];
        Span<byte> nextSeed = stackalloc byte[8];
        Span<byte> t = stackalloc byte[2 * operandBytes];
        Span<byte> hashInput = stackalloc byte[2 * operandBytes + 8];
        Span<byte> bWide = stackalloc byte[64];
        Span<byte> b = stackalloc byte[operandBytes];
        Span<byte> q = stackalloc byte[operandBytes];
        Span<byte> gx = stackalloc byte[operandBytes];
        Span<byte> gy = stackalloc byte[operandBytes];

        try
        {
            seed.CopyTo(currentSeed);
            p.CopyTo(t);
            a.CopyTo(t[operandBytes..]);
            t.CopyTo(hashInput);
            gx.Clear();

            int attempt = 1;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // Шаг 2: B ← belt-hash(t ‖ seed) ‖ belt-hash(t ‖ (seed ⊞ ⟨1⟩_64))
                currentSeed.CopyTo(hashInput[(2 * operandBytes)..]);
                hash.ComputeHash(hashInput, bWide[..32]);

                currentSeed.CopyTo(nextSeed);
                BignValidation.AddOneLe64(nextSeed);
                nextSeed.CopyTo(hashInput[(2 * operandBytes)..]);
                hash.ComputeHash(hashInput, bWide[32..]);

                // Шаг 3: b ← B̄ mod p
                field.Reduce(bWide, b);

                // Шаги 4–5: b > 0 (IsQuadraticResidue(0) в ядре равно true), (b/p) = 1 и несингулярность
                if (BignValidation.IsZero(b) || !field.IsQuadraticResidue(b) || !IsNonSingularCurve(field, a, b))
                {
                    onSeedRejected?.Invoke(currentSeed, attempt++);
                    nextSeed.CopyTo(currentSeed);
                    continue;
                }

                // Шаг 6: подсчёт порядка группы или подстановка известного knownOrder
                q.Clear();
                if (pointCounter is not null)
                {
                    if (!pointCounter(p, a, b, q, cancellationToken))
                    {
                        onSeedRejected?.Invoke(currentSeed, attempt++);
                        nextSeed.CopyTo(currentSeed);
                        continue;
                    }
                }
                else
                {
                    knownOrder.CopyTo(q);
                }

                // Шаг 7: 2^(2l-1) < q < 2^(2l), простота q, q ≠ p и стойкость к MOV
                if (!IsValidGroupOrder(p, q))
                {
                    onSeedRejected?.Invoke(currentSeed, attempt++);
                    nextSeed.CopyTo(currentSeed);
                    continue;
                }

                // Шаг 8: y_G ← b^((p+1)/4) mod p, x_G ← 0
                if (!field.Sqrt(b, gy))
                {
                    onSeedRejected?.Invoke(currentSeed, attempt++);
                    nextSeed.CopyTo(currentSeed);
                    continue;
                }

                // Шаг 9: возврат параметров (Oid пуст, Cofactor = 1)
                return new BignCurveParameters(level, p, a, b, currentSeed, gx, gy, q, cofactor: 1);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(currentSeed);
            CryptographicOperations.ZeroMemory(nextSeed);
            CryptographicOperations.ZeroMemory(t);
            CryptographicOperations.ZeroMemory(hashInput);
            CryptographicOperations.ZeroMemory(bWide);
            CryptographicOperations.ZeroMemory(b);
            CryptographicOperations.ZeroMemory(q);
            CryptographicOperations.ZeroMemory(gx);
            CryptographicOperations.ZeroMemory(gy);
        }
    }

    private static bool IsValidGroupOrder(ReadOnlySpan<byte> p, ReadOnlySpan<byte> q)
    {
        if (!BignValidation.HasTopBit(q))
            return false;

        return IsValidGroupOrder(BignMath.FromLittleEndian(p), BignMath.FromLittleEndian(q));
    }

    private static bool IsValidGroupOrder(BigInteger pBig, BigInteger qBig)
        => BignMath.IsProbablePrime(qBig) && pBig != qBig && PassesMovCheck(pBig, qBig);

    private static bool PassesMovCheck(BigInteger pBig, BigInteger qBig)
    {
        BigInteger baseMod = pBig % qBig;
        BigInteger value = baseMod;
        for (int m = 1; m <= MovMaxExponent; m++)
        {
            if (value.IsOne)
                return false;
            value = value * baseMod % qBig;
        }

        return true;
    }

    private static bool IsNonSingularCurve(IBignField field, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        try
        {
            BignCurveFactory.Create(field, a, b);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
