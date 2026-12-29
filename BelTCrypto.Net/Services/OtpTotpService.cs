using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Services;

internal sealed class OtpTotpService : IOtpTotpService
{
    // Ёмкость кэша принятых отметок T: при переполнении удаляются наименьшие (устаревшие).
    private const int MaxAcceptedMarks = 1024;

    private readonly IOtpTotp _totpCore;
    private readonly object _sync = new();

    // Принятые отметки T (защита от replay в пределах временного окна); только метки, не секреты.
    private readonly SortedSet<ulong> _acceptedMarks = new();
    private bool _isDisposed;

    public OtpTotpService(IOtpTotp totpCore)
    {
        _totpCore = totpCore ?? throw new ArgumentNullException(nameof(totpCore));
    }

    public string Generate(ISecureCryptoKey key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        OtpServiceValidation.EnsureNonEmptyKey(key);
        OtpServiceValidation.EnsureDigits(digits);

        string? result = null;
        key.UseKey(rawKey => result = _totpCore.GenerateTotp(rawKey, tUnix, t0, timeStepSeconds, digits));
        return result!;
    }

    public bool Verify(ISecureCryptoKey key, string password, ulong tUnix, ulong t0, uint timeStepSeconds,
                       int pastSteps, int futureSteps)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(password);
        OtpServiceValidation.EnsureNonEmptyKey(key);
        OtpServiceValidation.EnsureNonNegative(pastSteps, nameof(pastSteps));
        OtpServiceValidation.EnsureNonNegative(futureSteps, nameof(futureSteps));

        if (t0 > tUnix)
            throw new ArgumentException("Базовая отметка T0 не должна превосходить текущую отметку T (BRNG-NET-103).", nameof(t0));
        if (timeStepSeconds == 0)
            throw new ArgumentException("Шаг времени Ts должен быть натуральным числом (BRNG-NET-106).", nameof(timeStepSeconds));
        if (password.Length is not (6 or 7 or 8))
            return false;

        ulong tCurrent = (tUnix - t0) / timeStepSeconds;

        lock (_sync)
        {
            // Окно допуска: T_current − pastSteps … T_current + futureSteps (по модулю 2^64).
            for (long offset = -(long)pastSteps; offset <= futureSteps; offset++)
            {
                ulong t = offset < 0
                    ? unchecked(tCurrent - (ulong)(-offset))
                    : unchecked(tCurrent + (ulong)offset);

                if (_acceptedMarks.Contains(t))
                    continue; // Пароль уже принимался в этом окне — replay отклоняется.

                // Генерация пароля для отметки T окна: пересчитываем входное время по T.
                ulong tUnixForMark = t * timeStepSeconds + t0;
                string expected = Generate(key, tUnixForMark, t0, timeStepSeconds, password.Length);

                if (OtpPasswordComparer.EqualsConstantTime(password, expected))
                {
                    _acceptedMarks.Add(t);
                    while (_acceptedMarks.Count > MaxAcceptedMarks)
                        _acceptedMarks.Remove(_acceptedMarks.Min);
                    return true;
                }
            }
            return false;
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
        _acceptedMarks.Clear();
    }
}
