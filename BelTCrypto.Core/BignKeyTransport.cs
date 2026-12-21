using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Транспорт ключа bign-keytransport (СТБ 34.101.45-2013, п. 7.2).
/// </summary>
internal sealed class BignKeyTransport : IBignKeyTransport
{
    private const int MaxRandomAttempts = 1024;

    private readonly IBignKeyService _keyService;
    private readonly IBelTKwp _kwp;
    private readonly BignRandomFillHandler _randomFill;

    internal BignKeyTransport(IBignKeyService keyService, IBelTKwp kwp,
        BignRandomFillHandler randomFill)
    {
        _keyService = keyService;
        _kwp = kwp;
        _randomFill = randomFill ?? throw new ArgumentNullException(nameof(randomFill));
    }

    public void Wrap(BignCurveParameters parameters, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> header, ReadOnlySpan<byte> publicKey, Span<byte> token)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        token.Clear();
        if (key.Length < 16)
            throw new ArgumentException("Транспортируемый ключ X должен содержать не менее 16 байт (TRANS-001).", nameof(key));
        if (header.Length != 16 || publicKey.Length != 2 * n || token.Length != n + key.Length + 16)
            throw new ArgumentException("Неверная длина заголовка, открытого ключа или токена (ARG-001).");
        if (key.Overlaps(token, out _) || header.Overlaps(token, out _) || publicKey.Overlaps(token, out _))
            throw new ArgumentException("Входные и выходные буферы не должны пересекаться (ARG-001).");
        if (!_keyService.ValidatePublicKey(parameters, publicKey))
            throw new ArgumentException("Открытый ключ получателя не прошёл bign-valpubkey (TRANS-002).", nameof(publicKey));

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        Span<byte> k = stackalloc byte[n];
        Span<byte> theta = stackalloc byte[32];
        Span<byte> sharedX = stackalloc byte[n];
        Span<byte> sharedY = stackalloc byte[n];
        Span<byte> ry = stackalloc byte[n];
        try
        {
            GenerateRandomNonce(parameters.Q, k, context.Order);

            // Шаг 3: theta = <kQ>_256.
            context.Curve.MultiplyScalar(k, publicKey[..n], publicKey[n..], false,
                sharedX, sharedY, out bool infinity);
            if (infinity)
                throw new CryptographicException("Не удалось вычислить общий секрет bign-keytransport.");
            sharedX[..32].CopyTo(theta);

            // Шаги 2 и 4: R = kG и Y = x_R || belt-keywrap(X,I,theta).
            context.Curve.MultiplyScalar(k, parameters.Gx, parameters.Gy, false,
                token[..n], ry, out infinity);
            if (infinity)
            {
                token.Clear();
                throw new CryptographicException("Не удалось вычислить эфемерную точку bign-keytransport.");
            }
            _kwp.Protect(key, header, theta, token[n..]);
        }
        catch
        {
            token.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(k);
            CryptographicOperations.ZeroMemory(theta);
        }
    }

    public bool TryUnwrap(BignCurveParameters parameters, ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> header, ReadOnlySpan<byte> d, Span<byte> key)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        key.Clear();
        if (header.Length != 16 || d.Length != n)
        {
            key.Clear();
            throw new ArgumentException("Неверная длина заголовка или личного ключа (ARG-001).");
        }
        if (token.Length < n + 32)
        {
            key.Clear();
            return false;
        }
        if (key.Length != token.Length - n - 16)
        {
            key.Clear();
            throw new ArgumentException("Неверная длина выходного буфера (ARG-001).");
        }
        if (token.Overlaps(key, out _) || header.Overlaps(key, out _) || d.Overlaps(key, out _))
            throw new ArgumentException("Входные и выходные буферы не должны пересекаться (ARG-001).");

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger order = context.Order;
        BigInteger privateKey = BignMath.FromLittleEndian(d);
        if (privateKey.IsZero || privateKey >= context.Order)
        {
            key.Clear();
            return false;
        }

        BigInteger x = BignMath.FromLittleEndian(token[..n]);
        BigInteger p = BignMath.FromLittleEndian(parameters.P);
        if (x >= p)
        {
            key.Clear();
            return false;
        }

        Span<byte> rhs = stackalloc byte[n];
        Span<byte> y = stackalloc byte[n];
        Span<byte> sharedX = stackalloc byte[n];
        Span<byte> sharedY = stackalloc byte[n];
        Span<byte> theta = stackalloc byte[32];
        try
        {
            // Шаги 5–6: восстановление R = (x_R,y_R).
            context.Field.Mul(token[..n], token[..n], rhs);
            context.Field.Add(rhs, parameters.A, rhs);
            context.Field.Mul(rhs, token[..n], rhs);
            context.Field.Add(rhs, parameters.B, rhs);
            if (!context.Field.Sqrt(rhs, y))
            {
                key.Clear();
                return false;
            }

            // Шаг 7: theta = <dR>_256.
            context.Curve.MultiplyScalar(d, token[..n], y, false,
                sharedX, sharedY, out bool infinity);
            if (infinity)
            {
                key.Clear();
                return false;
            }
            sharedX[..32].CopyTo(theta);

            // Шаги 8–9: belt-keyunwrap с проверкой целостности и заголовка.
            bool valid = _kwp.Unprotect(token[n..], header, theta, key);
            if (!valid)
                key.Clear();
            return valid;
        }
        catch
        {
            key.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(theta);
        }
    }

    private void GenerateRandomNonce(ReadOnlySpan<byte> q, Span<byte> k, BigInteger order)
    {
        for (int attempt = 0; attempt < MaxRandomAttempts; attempt++)
        {
            try
            {
                _randomFill(k);
            }
            catch (Exception ex)
            {
                throw new CryptographicException("Источник случайности не смог выработать k (TRANS-003).", ex);
            }

            BigInteger candidate = BignMath.FromLittleEndian(k);
            if (!candidate.IsZero && candidate < order)
                return;
        }

        throw new CryptographicException("Не удалось получить k из диапазона [1, q-1] за 1024 попытки (TRANS-003).");
    }
}
