using System.Buffers.Binary;
using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Генерация одноразовых паролей в режиме HOTP (СТБ 34.101.47-2017, Приложение А, otp-hotp).
/// </summary>
internal sealed class OtpHotp : IOtpHotp
{
    private readonly IBrngHmac _hmac;

    public OtpHotp(IBrngHmac hmac)
    {
        _hmac = hmac ?? throw new ArgumentNullException(nameof(hmac));
    }

    /// <inheritdoc />
    public string GenerateHotp(ReadOnlySpan<byte> key, ulong counter, int digits)
    {
        if (key.IsEmpty)
            throw new ArgumentException("Ключ K не должен быть пустым.", nameof(key));
        if (digits is not (6 or 7 or 8))
            throw new ArgumentException("Количество цифр d должно принимать значения 6, 7 или 8.", nameof(digits));

        // Шаг 1: W ← ⟨C⟩₆₄ (big-endian порядок октетов).
        Span<byte> w = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(w, counter);
        // Шаг 2: Y ← HMAC[h](K, W).
        Span<byte> y = stackalloc byte[32];
        try
        {
            _hmac.ComputeMac(key, w, y);
            // Шаги 3–4: R ← otp-dt(d, Y); возврат R.
            return OtpTruncation.Compute(digits, y);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(y);
            CryptographicOperations.ZeroMemory(w);
        }
    }
}
