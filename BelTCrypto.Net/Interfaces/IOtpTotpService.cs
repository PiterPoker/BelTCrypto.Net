
namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Сервис одноразовых паролей TOTP (СТБ 34.101.47-2017, Приложение А, otp-totp).
/// Генерация — stateless; верификация stateful хранит множество принятых отметок T
/// для защиты от повторного предъявления пароля в рамках того же временного окна.
/// </summary>
public interface IOtpTotpService : IDisposable
{
    /// <summary>Генерирует одноразовый пароль для отметки времени (клиентская сторона).</summary>
    string Generate(ISecureCryptoKey key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits);

    /// <summary>
    /// Серверная верификация: окно допуска [-pastSteps, futureSteps] шагов Ts
    /// вокруг T = floor((tUnix − T0)/Ts). Пароль, уже принятый в рамках принятого окна T,
    /// повторно не принимается. Требуется T0 ≤ T (иначе ArgumentException, BRNG-NET-103).
    /// </summary>
    bool Verify(ISecureCryptoKey key, string password, ulong tUnix, ulong t0, uint timeStepSeconds,
                int pastSteps, int futureSteps);
}
