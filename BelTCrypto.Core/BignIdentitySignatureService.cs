using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Идентификационная электронная цифровая подпись bign-ibs
/// (СТБ 34.101.45-2013, Приложение В).
/// </summary>
internal sealed class BignIdentitySignatureService : IBignIdentitySignatureService
{
    private const int MaxRandomAttempts = 1024;

    private readonly IBignKeyService _keyService;
    private readonly IBignNonceGenerator _nonceGenerator;
    private readonly IBignOidCodec _oidCodec;
    private readonly BignRandomFillHandler _randomFill;
    private readonly IBelTHash _beltHash;

    internal BignIdentitySignatureService(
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

    public bool TryExtractHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> trustedPublicKey,
        Span<byte> privateKey, Span<byte> publicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        ValidateExtractBuffers(idHash, trustedPublicKey, privateKey, publicKey, n);
        if (signature.Overlaps(privateKey) || signature.Overlaps(publicKey))
            throw new ArgumentException("Входные и выходные буферы не должны пересекаться (ARG-001).");
        privateKey.Clear();
        publicKey.Clear();
        if (signature.Length != n + n / 2)
            return false;
        ValidateOid(hashOidDer);
        if (trustedPublicKey.Length != 2 * n || !_keyService.ValidatePublicKey(parameters, trustedPublicKey))
            return false;

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger s1 = BignMath.FromLittleEndian(signature[(n / 2)..]);
        if (s1 >= context.Order)
            return false;

        Span<byte> privateCopy = stackalloc byte[n];
        Span<byte> scalar = stackalloc byte[n];
        Span<byte> x1 = stackalloc byte[n];
        Span<byte> y1 = stackalloc byte[n];
        Span<byte> x2 = stackalloc byte[n];
        Span<byte> y2 = stackalloc byte[n];
        Span<byte> x = stackalloc byte[n];
        Span<byte> y = stackalloc byte[n];
        try
        {
            // Шаги 4–6: e = (S1 + H0) mod q, V = eG + (S0 + 2^l)Q.
            BigInteger h0 = BignMath.FromLittleEndian(idHash);
            BigInteger e = BignMath.Mod(s1 + h0, context.Order);
            BignMath.ToLittleEndian(e, privateCopy);
            context.Curve.MultiplyScalar(privateCopy, parameters.Gx, parameters.Gy, false,
                x1, y1, out bool infinity1);

            BigInteger s0 = BignMath.FromLittleEndian(signature[..(n / 2)]) + (BigInteger.One << (n * 4));
            BignMath.ToLittleEndian(s0, scalar);
            context.Curve.MultiplyScalar(scalar, trustedPublicKey[..n], trustedPublicKey[n..], false,
                x2, y2, out bool infinity2);
            context.Curve.Add(x1, y1, infinity1, x2, y2, infinity2, x, y, out bool infinity);
            if (infinity)
                return false;

            // Шаги 7–10: контроль S0 и возврат (e, R).
            Span<byte> expectedS0 = stackalloc byte[n / 2];
            ComputeControl(hashOidDer, x, idHash, default, expectedS0);
            if (!CryptographicOperations.FixedTimeEquals(signature[..(n / 2)], expectedS0))
                return false;

            privateCopy.CopyTo(privateKey);
            x.CopyTo(publicKey);
            y.CopyTo(publicKey[n..]);
            return true;
        }
        catch
        {
            privateKey.Clear();
            publicKey.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateCopy);
            CryptographicOperations.ZeroMemory(scalar);
        }
    }

    public bool TryExtract(BignCurveParameters parameters, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> trustedPublicKey,
        Span<byte> privateKey, Span<byte> publicKey)
    {
        byte[] idHash = ComputeBeltHash(parameters, id);
        return TryExtractHash(parameters, BignNonceGenerator.BeltHashOidDer, idHash,
            signature, trustedPublicKey, privateKey, publicKey);
    }

    public void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> privateKey,
        Span<byte> signature)
        => SignCore(parameters, hashOidDer, idHash, messageHash, privateKey,
            default, signature, false);

    public void SignHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> additionalData, Span<byte> signature)
        => SignCore(parameters, hashOidDer, idHash, messageHash, privateKey,
            additionalData, signature, true);

    public void Sign(BignCurveParameters parameters, ReadOnlySpan<byte> id, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> privateKey, Span<byte> signature)
    {
        byte[] idHash = ComputeBeltHash(parameters, id);
        byte[] messageHash = ComputeBeltHash(parameters, message);
        SignHash(parameters, BignNonceGenerator.BeltHashOidDer, idHash, messageHash, privateKey, signature);
    }

    public void SignDeterministic(BignCurveParameters parameters, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        byte[] idHash = ComputeBeltHash(parameters, id);
        byte[] messageHash = ComputeBeltHash(parameters, message);
        SignHash(parameters, BignNonceGenerator.BeltHashOidDer, idHash, messageHash,
            privateKey, additionalData, signature);
    }

    public bool VerifyHash(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> trustedPublicKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        if (signature.Length != n + n / 2)
            return false;
        ValidateHashInputs(idHash, messageHash, n);
        ValidateOid(hashOidDer);
        if (publicKey.Length != 2 * n || trustedPublicKey.Length != 2 * n ||
            !_keyService.ValidatePublicKey(parameters, publicKey) ||
            !_keyService.ValidatePublicKey(parameters, trustedPublicKey))
            return false;

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger s1 = BignMath.FromLittleEndian(signature[(n / 2)..]);
        if (s1 >= context.Order)
            return false;

        Span<byte> scalar = stackalloc byte[n];
        Span<byte> x1 = stackalloc byte[n];
        Span<byte> y1 = stackalloc byte[n];
        Span<byte> x2 = stackalloc byte[n];
        Span<byte> y2 = stackalloc byte[n];
        Span<byte> qx = stackalloc byte[n];
        Span<byte> qy = stackalloc byte[n];
        Span<byte> wx = stackalloc byte[n];
        Span<byte> wy = stackalloc byte[n];
        Span<byte> x = stackalloc byte[n];
        Span<byte> y = stackalloc byte[n];
        try
        {
            // Шаг 7: t = <belt-hash(OID(h) || <R>_(2l) || H0)>_l.
            Span<byte> t = stackalloc byte[n / 2];
            ComputeControl(hashOidDer, publicKey[..n], idHash, default, t);

            // Шаг 8: V = ((S1 + H) mod q)G + (S0 + 2^l)(R - (t + 2^l)Q).
            BigInteger h = BignMath.FromLittleEndian(messageHash);
            BignMath.ToLittleEndian(BignMath.Mod(s1 + h, context.Order), scalar);
            context.Curve.MultiplyScalar(scalar, parameters.Gx, parameters.Gy, false,
                x1, y1, out bool infinity1);

            BigInteger tScalar = BignMath.FromLittleEndian(t) + (BigInteger.One << (n * 4));
            BignMath.ToLittleEndian(tScalar, scalar);
            context.Curve.MultiplyScalar(scalar, trustedPublicKey[..n], trustedPublicKey[n..], false,
                qx, qy, out bool infinity2);
            if (!infinity2)
            {
                BigInteger modulus = BignMath.FromLittleEndian(parameters.P);
                BigInteger negativeY = BignMath.Mod(-BignMath.FromLittleEndian(qy), modulus);
                BignMath.ToLittleEndian(negativeY, qy);
            }
            context.Curve.Add(publicKey[..n], publicKey[n..], false, qx, qy, infinity2,
                wx, wy, out bool infinity3);

            BigInteger s0 = BignMath.FromLittleEndian(signature[..(n / 2)]) + (BigInteger.One << (n * 4));
            BignMath.ToLittleEndian(s0, scalar);
            context.Curve.MultiplyScalar(scalar, wx, wy, infinity3, x2, y2, out bool infinity4);
            context.Curve.Add(x1, y1, infinity1, x2, y2, infinity4, x, y, out bool infinity);
            if (infinity)
                return false;

            // Шаги 9–11: V != O и S0 = t.
            Span<byte> expectedS0 = stackalloc byte[n / 2];
            ComputeControl(hashOidDer, x, idHash, messageHash, expectedS0);
            return CryptographicOperations.FixedTimeEquals(signature[..(n / 2)], expectedS0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scalar);
        }
    }

    public bool Verify(BignCurveParameters parameters, ReadOnlySpan<byte> id, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> trustedPublicKey)
    {
        byte[] idHash = ComputeBeltHash(parameters, id);
        byte[] messageHash = ComputeBeltHash(parameters, message);
        return VerifyHash(parameters, BignNonceGenerator.BeltHashOidDer, idHash, messageHash,
            signature, publicKey, trustedPublicKey);
    }

    private void SignCore(BignCurveParameters parameters, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> additionalData, Span<byte> signature, bool deterministic)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int n = parameters.OperandBytes;
        ValidateHashInputs(idHash, messageHash, n);
        ValidateOid(hashOidDer);
        if (privateKey.Length != n || signature.Length != n + n / 2)
        {
            signature.Clear();
            throw new ArgumentException($"Личный ключ должен быть {n} байт, подпись — {n + n / 2} байт (ARG-001).");
        }
        if (hashOidDer.Overlaps(signature) || idHash.Overlaps(signature) ||
            messageHash.Overlaps(signature) || privateKey.Overlaps(signature) ||
            additionalData.Overlaps(signature))
        {
            signature.Clear();
            throw new ArgumentException("Входные и выходные буферы не должны пересекаться (ARG-001).");
        }

        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        BigInteger e = BignMath.FromLittleEndian(privateKey);
        if (e.IsZero || e >= context.Order)
        {
            signature.Clear();
            throw new ArgumentException("Личный ключ e должен быть числом из диапазона [1, q-1] (IBS-002).", nameof(privateKey));
        }

        Span<byte> privateCopy = stackalloc byte[n];
        Span<byte> k = stackalloc byte[n];
        Span<byte> x = stackalloc byte[n];
        Span<byte> y = stackalloc byte[n];
        try
        {
            privateKey.CopyTo(privateCopy);
            if (deterministic)
                _nonceGenerator.Generate(parameters.Q, privateCopy, hashOidDer, messageHash, k, additionalData);
            else
                GenerateRandomNonce(parameters.Q, k);

            // Шаги 4–5: V = kG, S0 = <belt-hash(OID(h) || <V>_(2l) || H0 || H)>_l.
            context.Curve.MultiplyScalar(k, parameters.Gx, parameters.Gy, false,
                x, y, out bool infinity);
            if (infinity)
                throw new CryptographicException("Не удалось вычислить точку V для bign-ibs.");
            ComputeControl(hashOidDer, x, idHash, messageHash, signature[..(n / 2)]);

            // Шаги 6–8: S1 = <(k - H - (S0 + 2^l)e) mod q>_(2l).
            BigInteger nonce = BignMath.FromLittleEndian(k);
            BigInteger h = BignMath.FromLittleEndian(messageHash);
            BigInteger s0 = BignMath.FromLittleEndian(signature[..(n / 2)]);
            BigInteger s1 = BignMath.Mod(nonce - h - (s0 + (BigInteger.One << (n * 4))) * e, context.Order);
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
                throw new CryptographicException("Источник случайности не смог выработать k (IBS-003).", ex);
            }

            BigInteger candidate = BignMath.FromLittleEndian(k);
            if (!candidate.IsZero && candidate < order)
                return;
        }

        throw new CryptographicException("Не удалось получить k из диапазона [1, q-1] за 1024 попытки (IBS-003).");
    }

    private void ValidateHashInputs(ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, int n)
    {
        if (idHash.Length != n || messageHash.Length != n)
            throw new ArgumentException($"Хэш-значения H0 и H должны иметь длину {n} байт (ARG-001).");
    }

    private void ValidateOid(ReadOnlySpan<byte> hashOidDer)
    {
        try
        {
            _oidCodec.Decode(hashOidDer);
        }
        catch (Exception ex) when (ex is ArgumentException)
        {
            throw new ArgumentException("Идентификатор OID(h) должен быть каноническим DER-представлением (IBS-001).", nameof(hashOidDer), ex);
        }
    }

    private static void ValidateExtractBuffers(ReadOnlySpan<byte> idHash,
        ReadOnlySpan<byte> trustedPublicKey, Span<byte> privateKey, Span<byte> publicKey, int n)
    {
        if (idHash.Length != n || privateKey.Length != n || publicKey.Length != 2 * n)
            throw new ArgumentException($"Хэш-значение и личный ключ должны быть {n} байт, открытый ключ — {2 * n} байт (ARG-001).");
        if (privateKey.Overlaps(publicKey) || idHash.Overlaps(privateKey) || idHash.Overlaps(publicKey) ||
            trustedPublicKey.Overlaps(privateKey) || trustedPublicKey.Overlaps(publicKey))
            throw new ArgumentException("Входные и выходные буферы не должны пересекаться (ARG-001).");
    }

    private void ComputeControl(ReadOnlySpan<byte> hashOidDer, ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, Span<byte> control)
    {
        int length = checked(hashOidDer.Length + x.Length + idHash.Length + messageHash.Length);
        byte[] rented = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            Span<byte> input = rented.AsSpan(0, length);
            hashOidDer.CopyTo(input);
            int offset = hashOidDer.Length;
            x.CopyTo(input[offset..]);
            offset += x.Length;
            idHash.CopyTo(input[offset..]);
            offset += idHash.Length;
            messageHash.CopyTo(input[offset..]);
            Span<byte> hash = stackalloc byte[32];
            _beltHash.ComputeHash(input, hash);
            hash[..control.Length].CopyTo(control);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private byte[] ComputeBeltHash(BignCurveParameters parameters, ReadOnlySpan<byte> value)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (parameters.OperandBytes != 32)
            throw new ArgumentException("Для bign-ibs-with-hbelt хэш-значение должно иметь длину 2l бит (ARG-001).");

        byte[] hash = new byte[32];
        _beltHash.ComputeHash(value, hash);
        return hash;
    }
}
