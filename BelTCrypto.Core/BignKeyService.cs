using System.Security.Cryptography;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация алгоритмов bign-genkeypair (СТБ 34.101.45-2013, п. 6.2.2) и
/// bign-valpubkey (п. 6.2.3). Класс не хранит изменяемого состояния между вызовами
/// и потокобезопасен при использовании потокобезопасного источника случайности.
/// </summary>
internal sealed class BignKeyService : IBignKeyService
{
    private readonly BignRandomFillHandler _randomFill;

    /// <summary>
    /// Создаёт сервис с системным криптографическим источником случайности
    /// (<see cref="RandomNumberGenerator.Fill(Span{byte})"/>).
    /// </summary>
    public BignKeyService()
        : this(static destination => RandomNumberGenerator.Fill(destination))
    {
    }

    /// <summary>
    /// Создаёт сервис с пользовательским источником случайности (СТБ 34.101.45-2013, п. 5.4).
    /// </summary>
    /// <param name="randomFill">Обработчик, полностью заполняющий буфер равномерно распределёнными случайными байтами.</param>
    /// <exception cref="ArgumentNullException">Обработчик источника случайности не задан (KEY-004).</exception>
    public BignKeyService(BignRandomFillHandler randomFill)
    {
        if (randomFill is null)
            throw new ArgumentNullException(nameof(randomFill), BignValidation.Key004NullRandomFill);

        _randomFill = randomFill;
    }

    public void GenerateKeyPair(BignCurveParameters parameters, Span<byte> d, Span<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;

        if (d.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(d));
        if (publicKey.Length != 2 * n)
            throw new ArgumentException(BignValidation.Key002InvalidPublicKeyLength, nameof(publicKey));

        ReadOnlySpan<byte> q = parameters.Q;
        ValidateOrder(q, n);

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        Span<byte> qx = stackalloc byte[n];
        Span<byte> qy = stackalloc byte[n];
        bool completed = false;

        try
        {
            // Шаг 1 п. 6.2.2 (п. 5.4): равномерный выбор d ∈ {1, …, q − 1} методом отбраковки
            while (true)
            {
                _randomFill(d);
                if (!BignValidation.IsZero(d) && BignValidation.CompareLittleEndian(d, q) < 0)
                    break;

                // Отклонённый кандидат (d = 0 или d ≥ q) затирается перед повторным заполнением
                CryptographicOperations.ZeroMemory(d);
            }

            // Шаги 2–3 п. 6.2.2: Q = (x_Q, y_Q) = d·G
            ComputePublicKeyCore(context, d, qx, qy, publicKey, n);
            completed = true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(qx);
            CryptographicOperations.ZeroMemory(qy);
            if (!completed)
                CryptographicOperations.ZeroMemory(d);
        }
    }

    public void GenerateKeyPair(BignNamedCurve curve, Span<byte> d, Span<byte> publicKey)
        => GenerateKeyPair(BignCurveParametersFactory.Get(curve), d, publicKey);

    public BignKeyPair GenerateKeyPair(BignCurveParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        Span<byte> d = stackalloc byte[n];
        Span<byte> publicKey = stackalloc byte[2 * n];

        try
        {
            GenerateKeyPair(parameters, d, publicKey);
            return new BignKeyPair(d, publicKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    public BignKeyPair GenerateKeyPair(BignNamedCurve curve)
        => GenerateKeyPair(BignCurveParametersFactory.Get(curve));

    public void ComputePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> d, Span<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;

        if (d.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(d));
        if (publicKey.Length != 2 * n)
            throw new ArgumentException(BignValidation.Key002InvalidPublicKeyLength, nameof(publicKey));

        ReadOnlySpan<byte> q = parameters.Q;
        ValidateOrder(q, n);
        ValidatePrivateKey(d, q);

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        Span<byte> qx = stackalloc byte[n];
        Span<byte> qy = stackalloc byte[n];

        try
        {
            ComputePublicKeyCore(context, d, qx, qy, publicKey, n);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(qx);
            CryptographicOperations.ZeroMemory(qy);
        }
    }

    public void ComputePublicKey(BignNamedCurve curve, ReadOnlySpan<byte> d, Span<byte> publicKey)
        => ComputePublicKey(BignCurveParametersFactory.Get(curve), d, publicKey);

    public bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;

        if (publicKey.Length != 2 * n)
            throw new ArgumentException(BignValidation.Key002InvalidPublicKeyLength, nameof(publicKey));

        return ValidatePublicKeyCore(parameters, publicKey[..n], publicKey[n..]);
    }

    public bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> xQ, ReadOnlySpan<byte> yQ)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;

        if (xQ.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(xQ));
        if (yQ.Length != n)
            throw new ArgumentException(BignValidation.FormatOperandLength(n), nameof(yQ));

        return ValidatePublicKeyCore(parameters, xQ, yQ);
    }

    private static void ValidateOrder(ReadOnlySpan<byte> q, int n)
    {
        if (q.Length != n || !BignValidation.HasTopBit(q))
            throw new ArgumentException(BignValidation.Key003InvalidOrder, nameof(q));
    }

    private static void ValidatePrivateKey(ReadOnlySpan<byte> d, ReadOnlySpan<byte> q)
    {
        if (BignValidation.IsZero(d) || BignValidation.CompareLittleEndian(d, q) >= 0)
            throw new ArgumentException(BignValidation.Key001InvalidPrivateKey, nameof(d));
    }

    private static void ComputePublicKeyCore(
        BignCurveContext context,
        ReadOnlySpan<byte> d,
        Span<byte> qx,
        Span<byte> qy,
        Span<byte> publicKey,
        int n)
    {
        BignCurveParameters parameters = context.Parameters;
        context.Curve.MultiplyScalar(d, parameters.Gx, parameters.Gy, false, qx, qy, out bool infinity);
        if (infinity)
        {
            throw new InvalidOperationException(
                "Открытый ключ Q = d·G является точкой на бесконечности (СТБ 34.101.45-2013, п. 6.2.2).");
        }

        qx.CopyTo(publicKey);
        qy.CopyTo(publicKey[n..]);
    }

    private static bool ValidatePublicKeyCore(BignCurveParameters parameters, ReadOnlySpan<byte> xQ, ReadOnlySpan<byte> yQ)
    {
        // Шаг 1 п. 6.2.3: 0 ≤ x_Q, y_Q < p (нулевая x_Q допустима: G = (0, y_G) и (0, p − y_G) принимаются)
        if (BignValidation.CompareLittleEndian(xQ, parameters.P) >= 0 ||
            BignValidation.CompareLittleEndian(yQ, parameters.P) >= 0)
        {
            return false;
        }

        // Шаг 2 п. 6.2.3: y_Q² ≡ x_Q³ + a·x_Q + b (mod p); проверка q·Q = O стандартом не предусмотрена
        return BignCurveContext.GetOrCreate(parameters).Curve.IsOnCurve(xQ, yQ);
    }
}
