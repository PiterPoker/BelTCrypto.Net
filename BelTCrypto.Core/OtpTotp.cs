using System.Buffers.Binary;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Генерация одноразовых паролей в режиме TOTP (СТБ 34.101.47-2017, Приложение А, otp-totp).
/// </summary>
internal sealed class OtpTotp : IOtpTotp
{
    private readonly IBrngHmac _hmac;

    public OtpTotp(IBrngHmac hmac)
    {
        _hmac = hmac ?? throw new ArgumentNullException(nameof(hmac));
    }

    /// <inheritdoc />
    public string GenerateTotp(ReadOnlySpan<byte> key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits)
    {
        if (key.IsEmpty)
            throw new ArgumentException("Ключ K не должен быть пустым.", nameof(key));
        if (tUnix < t0)
            throw new ArgumentException("Отметка времени t должна быть не меньше базовой отметки T0.", nameof(tUnix));
        if (timeStepSeconds < 1)
            throw new ArgumentOutOfRangeException(nameof(timeStepSeconds), timeStepSeconds, "Шаг времени Ts должен быть натуральным числом.");
        if (digits is not (6 or 7 or 8))
            throw new ArgumentException("Количество цифр d должно принимать значения 6, 7 или 8.", nameof(digits));

        // Округление: T ← floor((t - T0) / Ts).
        ulong t = (tUnix - t0) / timeStepSeconds;

        // Генерация повторяет HOTP с заменой C на T.
        Span<byte> w = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(w, t);
        Span<byte> y = stackalloc byte[32];
        try
        {
            _hmac.ComputeMac(key, w, y);
            return OtpTruncation.Compute(digits, y);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(y);
            CryptographicOperations.ZeroMemory(w);
        }
    }
}
