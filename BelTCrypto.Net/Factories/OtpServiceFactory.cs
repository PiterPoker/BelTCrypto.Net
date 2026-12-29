using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Interfaces;
using BelTCrypto.Net.Services;

namespace BelTCrypto.Net.Factories;

/// <summary>
/// Фабрика сервисов одноразовых паролей (HOTP, TOTP, OCRA) — единственная точка их создания.
/// </summary>
public static class OtpServiceFactory
{
    /// <param name="initialCounter">Последнее использованное значение серверного счётчика; первым принимается initialCounter+1.</param>
    public static IOtpHotpService CreateHotpService(ulong initialCounter = 0)
    {
        return new OtpHotpService(OtpHotpFactory.Create(), initialCounter);
    }

    public static IOtpTotpService CreateTotpService()
    {
        return new OtpTotpService(OtpTotpFactory.Create());
    }

    /// <param name="initialCounter">Последнее использованное значение серверного счётчика (при флаге C).</param>
    public static IOtpOcraService CreateOcraService(ulong initialCounter = 0)
    {
        return new OtpOcraService(OtpOcraFactory.Create(), initialCounter);
    }
}
