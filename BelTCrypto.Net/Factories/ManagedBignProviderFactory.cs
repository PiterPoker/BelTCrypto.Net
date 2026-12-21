using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Interfaces;
using BelTCrypto.Net.Providers;

namespace BelTCrypto.Net.Factories;

/// <summary>Фабрика провайдеров bign с защищёнными личными ключами.</summary>
public static class ManagedBignProviderFactory
{
    /// <summary>Создаёт провайдер ЭЦП bign.</summary>
    public static IManagedBignSignatureProvider CreateSignature()
        => new ManagedBignSignatureProvider(BignSignatureServiceFactory.Create());

    /// <summary>Создаёт провайдер идентификационной ЭЦП bign-ibs.</summary>
    public static IManagedBignIdentitySignatureProvider CreateIdentitySignature()
        => new ManagedBignIdentitySignatureProvider(BignIdentitySignatureServiceFactory.Create());

    /// <summary>Создаёт провайдер транспорта ключа bign-keytransport.</summary>
    public static IManagedBignKeyTransportProvider CreateKeyTransport()
        => new ManagedBignKeyTransportProvider(BignKeyTransportFactory.Create());
}
