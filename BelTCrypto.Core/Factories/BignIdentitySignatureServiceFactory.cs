using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>Фабрика сервиса ИЭЦП bign-ibs (СТБ 34.101.45-2013, Приложение В).</summary>
public static class BignIdentitySignatureServiceFactory
{
    /// <summary>Создаёт сервис со случайным источником по умолчанию.</summary>
    public static IBignIdentitySignatureService Create() => new BignIdentitySignatureService(
        BignKeyServiceFactory.Create(), BignNonceGeneratorFactory.Create(),
        BignOidCodecFactory.Create(), System.Security.Cryptography.RandomNumberGenerator.Fill);

    /// <summary>Создаёт сервис с заданным источником случайности.</summary>
    public static IBignIdentitySignatureService Create(BignRandomFillHandler randomFill) => new BignIdentitySignatureService(
        BignKeyServiceFactory.Create(randomFill), BignNonceGeneratorFactory.Create(),
        BignOidCodecFactory.Create(), randomFill);
}
