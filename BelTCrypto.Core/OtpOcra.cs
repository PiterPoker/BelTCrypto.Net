using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Генерация одноразовых паролей в режиме OCRA (СТБ 34.101.47-2017, Приложение А, otp-ocra).
/// </summary>
internal sealed class OtpOcra : IOtpOcra
{
    private readonly IBrngHmac _hmac;

    public OtpOcra(IBrngHmac hmac)
    {
        _hmac = hmac ?? throw new ArgumentNullException(nameof(hmac));
    }

    /// <inheritdoc />
    public string Generate(ReadOnlySpan<byte> key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null)
    {
        if (key.IsEmpty)
            throw new ArgumentException("Ключ K не должен быть пустым.", nameof(key));
        ValidateChallenge(descriptor, challenge);
        ValidateParameters(descriptor, counter, passwordHash, sessionId, timestamp);

        // Максимальная длина данных X: |D| + 1 + 8 + 128 + |P| + 512 + 8
        // (Q дополняется нулями до 1024 бит = 128 октетов).
        int maxLength = Encoding.ASCII.GetByteCount(descriptor.Raw) + 1 + 8 + 128 + passwordHash.Length + 512 + 8;
        Span<byte> x = maxLength <= 2048 ? stackalloc byte[maxLength] : new byte[maxLength];
        try
        {
            int offset = 0;
            // Шаг 1: X ← D‖0x00.
            offset += Encoding.ASCII.GetBytes(descriptor.Raw, x[offset..]);
            x[offset++] = 0x00;
            // Шаг 2: если счётчик C подан, X ← X‖⟨C⟩₆₄ (big-endian октеты).
            if (descriptor.HasCounter)
            {
                BinaryPrimitives.WriteUInt64BigEndian(x[offset..], counter!.Value);
                offset += 8;
            }
            // Шаг 3: X ← X‖Q‖0^(1024−8|Q|) (Q дополняется нулями до 1024 бит).
            challenge.CopyTo(x[offset..]);
            offset += challenge.Length;
            x.Slice(offset, 128 - challenge.Length).Clear();
            offset += 128 - challenge.Length;
            // Шаг 4: если хэш-значение P подано, X ← X‖P.
            if (descriptor.HasPasswordHash)
            {
                passwordHash.CopyTo(x[offset..]);
                offset += passwordHash.Length;
            }
            // Шаг 5: если идентификатор S подан, X ← X‖S.
            if (descriptor.HasSessionId)
            {
                sessionId.CopyTo(x[offset..]);
                offset += sessionId.Length;
            }
            // Шаг 6: если отметка T подана, X ← X‖⟨T⟩₆₄ (big-endian октеты).
            if (descriptor.HasTimestamp)
            {
                BinaryPrimitives.WriteUInt64BigEndian(x[offset..], timestamp!.Value);
                offset += 8;
            }

            // Шаг 7: Y ← HMAC[h](K, X).
            Span<byte> y = stackalloc byte[32];
            try
            {
                _hmac.ComputeMac(key, x[..offset], y);
                // Шаги 8–9: R ← otp-dt(d, Y); возврат R.
                return OtpTruncation.Compute(descriptor.Digits, y);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(y);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(x);
        }
    }

    // Валидация запроса Q: длина 4..64, не превосходит q из описателя, все октеты в алфавите (BRNG-009).
    private static void ValidateChallenge(in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge)
    {
        if (challenge.Length is < 4 or > 64)
            throw new ArgumentException("Запрос Q должен состоять из 4..64 октетов.", nameof(challenge));
        foreach (byte b in challenge)
        {
            if (!IsInAlphabet(descriptor.ChallengeAlphabet, b))
                throw new ArgumentException("Октеты запроса Q должны принадлежать алфавиту, заданному описателем.", nameof(challenge));
        }
    }

    private static bool IsInAlphabet(char alphabet, byte b) => alphabet switch
    {
        'A' => b is >= (byte)'0' and <= (byte)'9' or >= (byte)'A' and <= (byte)'Z',
        'N' => b is >= (byte)'0' and <= (byte)'9',
        'H' => b is >= (byte)'0' and <= (byte)'9' or >= (byte)'A' and <= (byte)'F',
        _ => false,
    };

    // Параметр подаётся тогда и только тогда, когда соответствующий флаг задан описателем (BRNG-010, BRNG-011).
    private static void ValidateParameters(in OcraDescriptor descriptor, ulong? counter,
        ReadOnlySpan<byte> passwordHash, ReadOnlySpan<byte> sessionId, ulong? timestamp)
    {
        if (counter.HasValue != descriptor.HasCounter)
            throw new ArgumentException("Счётчик C подаётся тогда и только тогда, когда описатель содержит флаг C.", nameof(counter));
        if (!passwordHash.IsEmpty != descriptor.HasPasswordHash)
            throw new ArgumentException("Хэш-значение P подаётся тогда и только тогда, когда описатель содержит флаг P.", nameof(passwordHash));
        if (!sessionId.IsEmpty != descriptor.HasSessionId)
            throw new ArgumentException("Идентификатор S сеанса подаётся тогда и только тогда, когда описатель содержит флаг S.", nameof(sessionId));
        if (timestamp.HasValue != descriptor.HasTimestamp)
            throw new ArgumentException("Отметка T времени подаётся тогда и только тогда, когда описатель содержит флаг T.", nameof(timestamp));

        if (descriptor.HasSessionId && sessionId.Length != descriptor.SessionIdLength)
            throw new ArgumentException("Длина идентификатора сеанса S должна точно совпадать с длиной s из описателя.", nameof(sessionId));
    }
}
