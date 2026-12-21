using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика сервиса генерации и проверки параметров эллиптических кривых bign
/// (СТБ 34.101.45-2013, п. 6.1.3 bign-genec, п. 6.1.4 bign-valec).
/// </summary>
public static class BignEcParametersServiceFactory
{
    /// <summary>Создаёт новый экземпляр сервиса параметров эллиптических кривых.</summary>
    public static IBignEcParametersService Create() => new BignEcParametersService();
}
