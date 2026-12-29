using BelTCrypto.Core;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Net.Services;

internal sealed class OtpOcraService : IOtpOcraService
{
    private const int MaxAcceptedTimestamps = 1024;

    private readonly IOtpOcra _ocraCore;
    private readonly object _sync = new();

    // Серверный счётчик (при флаге C в описателе); по модулю 2^64.
    private ulong _serverCounter;
    // Принятые отметки T (защита от replay при флаге T без флага C).
    private readonly SortedSet<ulong> _acceptedTimestamps = new();
    private bool _isDisposed;

    public OtpOcraService(IOtpOcra ocraCore, ulong initialCounter = 0)
    {
        _ocraCore = ocraCore ?? throw new ArgumentNullException(nameof(ocraCore));
        _serverCounter = initialCounter;
    }

    public string Generate(ISecureCryptoKey key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        OtpServiceValidation.EnsureNonEmptyKey(key);

        // Размаскировка ключа: буфер стека до 512 байт, pinned-массив — для больших ключей.
        if (key.Length <= 512)
        {
            Span<byte> keyBuf = stackalloc byte[512];
            Span<byte> rawKey = keyBuf.Slice(0, key.Length);
            try
            {
                key.UnmaskInto(rawKey);
                return _ocraCore.Generate(rawKey, in descriptor, challenge,
                    counter, passwordHash, sessionId, timestamp);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBuf);
            }
        }
        else
        {
            byte[] pinnedKey = GC.AllocateArray<byte>(key.Length, pinned: true);
            try
            {
                key.UnmaskInto(pinnedKey);
                return _ocraCore.Generate(pinnedKey, in descriptor, challenge,
                    counter, passwordHash, sessionId, timestamp);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pinnedKey);
            }
        }
    }

    public bool Verify(ISecureCryptoKey key, in OcraDescriptor descriptor, string password,
        ReadOnlySpan<byte> challenge, ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(password);
        OtpServiceValidation.EnsureNonEmptyKey(key);

        // Предварительная валидация соответствия флагов описателя фактическим входам
        // (BRNG-NET-104) до обращения к Core. При флаге C отсутствие счётчика допустимо:
        // сервис проверяет значение C_server+1 (серверный сценарий).
        if (!descriptor.HasCounter && counter.HasValue)
            throw new ArgumentException("Счётчик C подаётся только когда описатель содержит флаг C (BRNG-NET-104).", nameof(counter));
        if (!passwordHash.IsEmpty != descriptor.HasPasswordHash)
            throw new ArgumentException("Хэш-значение P подаётся тогда и только тогда, когда описатель содержит флаг P (BRNG-NET-104).", nameof(passwordHash));
        if (!sessionId.IsEmpty != descriptor.HasSessionId)
            throw new ArgumentException("Идентификатор S сеанса подаётся тогда и только тогда, когда описатель содержит флаг S (BRNG-NET-104).", nameof(sessionId));
        if (timestamp.HasValue != descriptor.HasTimestamp)
            throw new ArgumentException("Отметка T подаётся тогда и только тогда, когда описатель содержит флаг T (BRNG-NET-104).", nameof(timestamp));

        if (password.Length != descriptor.Digits)
            return false;

        lock (_sync)
        {
            if (descriptor.HasCounter)
            {
                // Кандидаты: поданный счётчик (проверяется ровно он), иначе C_server+1 (по модулю 2^64).
                ulong candidate = counter ?? unchecked(_serverCounter + 1);
                string expected = Generate(key, in descriptor, challenge,
                    candidate, passwordHash, sessionId, timestamp);

                if (!OtpPasswordComparer.EqualsConstantTime(password, expected))
                    return false;

                // При серверном сценарии значения ≤ C_server уже принимались (replay).
                // При поданном счётчике replay не детектируется — сервер полагается на вход caller'а.
                if (!counter.HasValue && candidate <= _serverCounter)
                    return false;

                _serverCounter = candidate;
                return true;
            }

            string expectedPassword = Generate(key, in descriptor, challenge,
                counter, passwordHash, sessionId, timestamp);
            if (!OtpPasswordComparer.EqualsConstantTime(password, expectedPassword))
                return false;

            // Replay-защита по отметке T; без флагов C и T состояние сервиса не ведётся.
            if (descriptor.HasTimestamp)
            {
                ulong t = timestamp!.Value;
                if (_acceptedTimestamps.Contains(t))
                    return false;
                _acceptedTimestamps.Add(t);
                while (_acceptedTimestamps.Count > MaxAcceptedTimestamps)
                    _acceptedTimestamps.Remove(_acceptedTimestamps.Min);
            }
            return true;
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
        _acceptedTimestamps.Clear();
    }
}
