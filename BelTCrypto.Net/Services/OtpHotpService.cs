using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Services;

internal sealed class OtpHotpService : IOtpHotpService
{
    private readonly IOtpHotp _hotpCore;
    private readonly object _sync = new();

    // Серверный счётчик; ведётся по модулю 2^64 (переполнение — переход в 0, без исключения).
    private ulong _serverCounter;
    private bool _isDisposed;

    public OtpHotpService(IOtpHotp hotpCore, ulong initialCounter = 0)
    {
        _hotpCore = hotpCore ?? throw new ArgumentNullException(nameof(hotpCore));
        _serverCounter = initialCounter;
    }

    public string Generate(ISecureCryptoKey key, ulong counter, int digits)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        OtpServiceValidation.EnsureNonEmptyKey(key);
        OtpServiceValidation.EnsureDigits(digits);

        string? result = null;
        key.UseKey(rawKey => result = _hotpCore.GenerateHotp(rawKey, counter, digits));
        return result!;
    }

    public bool Verify(ISecureCryptoKey key, string password, int syncWindow)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(password);
        OtpServiceValidation.EnsureNonEmptyKey(key);
        OtpServiceValidation.EnsureNonNegative(syncWindow, nameof(syncWindow));

        if (password.Length is not (6 or 7 or 8))
            return false;

        lock (_sync)
        {
            // Проверка ведётся для C_server+1 … C_server+syncWindow (по модулю 2^64).
            // Значения ≤ C_server (включая уже принятые — replay) не рассматриваются.
            for (ulong step = 1; step <= (ulong)syncWindow; step++)
            {
                ulong candidate = unchecked(_serverCounter + step);
                string expected = Generate(key, candidate, password.Length);
                if (OtpPasswordComparer.EqualsConstantTime(password, expected))
                {
                    _serverCounter = candidate;
                    return true;
                }
            }
            return false;
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
    }
}
