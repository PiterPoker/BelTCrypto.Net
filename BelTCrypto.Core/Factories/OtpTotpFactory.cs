using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика генерации одноразовых паролей в режиме TOTP (СТБ 34.101.47-2017, Приложение А, otp-totp).
/// </summary>
public static class OtpTotpFactory
{
    public static IOtpTotp Create() => new OtpTotp(new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock()))));
}
