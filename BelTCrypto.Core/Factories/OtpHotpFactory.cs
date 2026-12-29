using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика генерации одноразовых паролей в режиме HOTP (СТБ 34.101.47-2017, Приложение А, otp-hotp).
/// </summary>
public static class OtpHotpFactory
{
    public static IOtpHotp Create() => new OtpHotp(new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock()))));
}
