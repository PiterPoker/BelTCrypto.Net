using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика генерации одноразовых паролей в режиме OCRA (СТБ 34.101.47-2017, Приложение А, otp-ocra).
/// </summary>
public static class OtpOcraFactory
{
    public static IOtpOcra Create() => new OtpOcra(new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock()))));
}
