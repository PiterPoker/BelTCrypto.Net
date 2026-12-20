using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика генератора одноразового личного ключа bign-genk
/// (СТБ 34.101.45-2013, п. 6.3.3).
/// </summary>
public static class BignNonceGeneratorFactory
{
    /// <summary>
    /// Создаёт генератор одноразового личного ключа bign-genk.
    /// </summary>
    public static IBignNonceGenerator Create() => new BignNonceGenerator();
}
