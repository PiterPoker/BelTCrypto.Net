using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>Фабрика сервиса ЭЦП bign (СТБ 34.101.45-2013, п. 7.1).</summary>
public static class BignSignatureServiceFactory
{
    /// <summary>Создаёт сервис со случайным источником по умолчанию.</summary>
    public static IBignSignatureService Create() => new BignSignatureService(
        BignKeyServiceFactory.Create(), BignNonceGeneratorFactory.Create(),
        BignOidCodecFactory.Create(), System.Security.Cryptography.RandomNumberGenerator.Fill);

    /// <summary>Создаёт сервис с заданным источником случайности.</summary>
    public static IBignSignatureService Create(BignRandomFillHandler randomFill) => new BignSignatureService(
        BignKeyServiceFactory.Create(randomFill), BignNonceGeneratorFactory.Create(),
        BignOidCodecFactory.Create(), randomFill);
}
