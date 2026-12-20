using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>Фабрика транспорта ключа bign (СТБ 34.101.45-2013, п. 7.2).</summary>
public static class BignKeyTransportFactory
{
    /// <summary>Создаёт сервис с системным источником случайности.</summary>
    public static IBignKeyTransport Create() => new BignKeyTransport(
        BignKeyServiceFactory.Create(), BelTKwpFactory.Create(),
        System.Security.Cryptography.RandomNumberGenerator.Fill);

    /// <summary>Создаёт сервис с заданным источником случайности.</summary>
    public static IBignKeyTransport Create(BignRandomFillHandler randomFill) => new BignKeyTransport(
        BignKeyServiceFactory.Create(randomFill), BelTKwpFactory.Create(), randomFill);
}
