using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Электронная цифровая подпись bign-sign / bign-verify
/// (СТБ 34.101.45-2013, п. 7.1).
/// </summary>
internal sealed class BignSignatureService : IBignSignatureService
{
    private const int MaxRandomAttempts = 1024;

    private readonly IBignKeyService _keyService;
    private readonly IBignNonceGenerator _nonceGenerator;
    private readonly IBignOidCodec _oidCodec;
    private readonly BignRandomFillHandler _randomFill;
    private readonly IBelTHash _beltHash;

    internal BignSignatureService(
        IBignKeyService keyService,
        IBignNonceGenerator nonceGenerator,
        IBignOidCodec oidCodec,
        BignRandomFillHandler randomFill)
    {
        _keyService = keyService;
        _nonceGenerator = nonceGenerator;
        _oidCodec = oidCodec;
        _randomFill = randomFill ?? throw new ArgumentNullException(nameof(randomFill));
        _beltHash = Factories.BelTHashFactory.Create();
    }

    public void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> d, Span<byte> signature)
        => SignCore(parameters, hashOidDer, hashValue, d, default, signature, false);

    public void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> additionalData, Span<byte> signature)
        => SignCore(parameters, hashOidDer, hashValue, d, additionalData, signature, true);

    public bool VerifyHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        if (signature.Length != n + n / 2)
            return false;

        ValidateHashInputs(parameters, hashOidDer, hashValue);
        if (!_keyService.ValidatePublicKey(parameters, publicKey))
            return false;

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger q = context.Order;
        BigInteger s1 = BignMath.FromLittleEndian(signature[(n / 2)..]);
        if (s1 >= q)
            return false;

        Span<byte> scalar = stackalloc byte[n];
        Span<byte> rx1 = stackalloc byte[n];
        Span<byte> ry1 = stackalloc byte[n];
        Span<byte> rx2 = stackalloc byte[n];
        Span<byte> ry2 = stackalloc byte[n];
        Span<byte> rx = stackalloc byte[n];
        Span<byte> ry = stackalloc byte[n];

        // Шаг 4: R = ((S1 + H) mod q)G + (S0 + 2^l)Q.
        BigInteger h = BignMath.FromLittleEndian(hashValue);
        BignMath.ToLittleEndian(BignMath.Mod(s1 + h, q), scalar);
        context.Curve.MultiplyScalar(scalar, parameters.Gx, parameters.Gy, false,
            rx1, ry1, out bool infinity1);

        BigInteger s0 = BignMath.FromLittleEndian(signature[..(n / 2)]) + (BigInteger.One << (n * 4));
        BignMath.ToLittleEndian(s0, scalar);
        context.Curve.MultiplyScalar(scalar, publicKey[..n], publicKey[n..], false,
            rx2, ry2, out bool infinity2);
        context.Curve.Add(rx1, ry1, infinity1, rx2, ry2, infinity2, rx, ry, out bool infinity);

        if (infinity)
            return false;

        Span<byte> expectedS0 = stackalloc byte[n / 2];
        ComputeS0(hashOidDer, rx, hashValue, expectedS0);
        return CryptographicOperations.FixedTimeEquals(signature[..(n / 2)], expectedS0);
    }

    public void Sign(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> d, Span<byte> signature)
    {
        byte[] hash = ComputeMessageHash(parameters, message);
        SignHash(parameters, BignNonceGenerator.BeltHashOidDer, hash, d, signature);
    }

    public void SignDeterministic(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> d, ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        byte[] hash = ComputeMessageHash(parameters, message);
        SignHash(parameters, BignNonceGenerator.BeltHashOidDer, hash, d, additionalData, signature);
    }

    public bool Verify(BignCurveParameters parameters, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        byte[] hash = ComputeMessageHash(parameters, message);
        return VerifyHash(parameters, BignNonceGenerator.BeltHashOidDer, hash, signature, publicKey);
    }

    private void SignCore(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> additionalData, Span<byte> signature, bool deterministic)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        ValidateHashInputs(parameters, hashOidDer, hashValue);
        if (d.Length != n || signature.Length != n + n / 2)
            throw new ArgumentException($"Личный ключ должен быть {n} байт, подпись — {n + n / 2} байт (ARG-001).");

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger privateKey = BignMath.FromLittleEndian(d);
        if (privateKey.IsZero || privateKey >= context.Order)
        {
            signature.Clear();
            throw new ArgumentException("Личный ключ d должен быть числом из диапазона [1, q-1] (SIGN-001).", nameof(d));
        }

        Span<byte> privateCopy = stackalloc byte[n];
        Span<byte> k = stackalloc byte[n];
        Span<byte> rx = stackalloc byte[n];
        Span<byte> ry = stackalloc byte[n];
        try
        {
            d.CopyTo(privateCopy);
            if (deterministic)
                _nonceGenerator.Generate(parameters.Q, privateCopy, hashOidDer, hashValue, k, additionalData);
            else
                GenerateRandomNonce(parameters.Q, k);

            // Шаг 3: R = kG.
            context.Curve.MultiplyScalar(k, parameters.Gx, parameters.Gy, false, rx, ry, out bool infinity);
            if (infinity)
                throw new CryptographicException("Не удалось вычислить точку R для bign-sign.");

            // Шаги 4–5: S0 и S1.
            ComputeS0(hashOidDer, rx, hashValue, signature[..(n / 2)]);
            BigInteger nonce = BignMath.FromLittleEndian(k);
            BigInteger h = BignMath.FromLittleEndian(hashValue);
            BigInteger s0 = BignMath.FromLittleEndian(signature[..(n / 2)]);
            BigInteger s1 = BignMath.Mod(nonce - h - (s0 + (BigInteger.One << (n * 4))) * privateKey, context.Order);
            BignMath.ToLittleEndian(s1, signature[(n / 2)..]);
        }
        catch
        {
            signature.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateCopy);
            CryptographicOperations.ZeroMemory(k);
        }
    }

    private void GenerateRandomNonce(ReadOnlySpan<byte> q, Span<byte> k)
    {
        BigInteger order = BignMath.FromLittleEndian(q);
        for (int attempt = 0; attempt < MaxRandomAttempts; attempt++)
        {
            try
            {
                _randomFill(k);
            }
            catch (Exception ex)
            {
                throw new CryptographicException("Источник случайности не смог выработать k (SIGN-003).", ex);
            }

            BigInteger candidate = BignMath.FromLittleEndian(k);
            if (!candidate.IsZero && candidate < order)
                return;
        }

        throw new CryptographicException("Не удалось получить k из диапазона [1, q-1] за 1024 попытки (SIGN-003).");
    }

    private void ValidateHashInputs(BignCurveParameters parameters,
        ReadOnlySpan<byte> hashOidDer, ReadOnlySpan<byte> hashValue)
    {
        int n = parameters.OperandBytes;
        if (hashValue.Length != n)
            throw new ArgumentException($"Хэш-значение H должно быть {n} байт (ARG-001).", nameof(hashValue));

        try
        {
            _oidCodec.Decode(hashOidDer);
        }
        catch (Exception ex) when (ex is ArgumentException)
        {
            throw new ArgumentException("Идентификатор OID(h) должен быть каноническим DER-представлением (SIGN-002).", nameof(hashOidDer), ex);
        }
    }

    private void ComputeS0(ReadOnlySpan<byte> hashOidDer, ReadOnlySpan<byte> rx,
        ReadOnlySpan<byte> hashValue, Span<byte> s0)
    {
        int length = checked(hashOidDer.Length + rx.Length + hashValue.Length);
        byte[] rented = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            Span<byte> input = rented.AsSpan(0, length);
            hashOidDer.CopyTo(input);
            rx.CopyTo(input[hashOidDer.Length..]);
            hashValue.CopyTo(input[(hashOidDer.Length + rx.Length)..]);
            Span<byte> hash = stackalloc byte[32];
            _beltHash.ComputeHash(input, hash);
            hash[..s0.Length].CopyTo(s0);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private byte[] ComputeMessageHash(BignCurveParameters parameters, ReadOnlySpan<byte> message)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (parameters.OperandBytes != 32)
            throw new ArgumentException("Для bign-with-hbelt хэш-значение должно иметь длину 2l бит (ARG-001).");

        byte[] hash = new byte[32];
        _beltHash.ComputeHash(message, hash);
        return hash;
    }
}
