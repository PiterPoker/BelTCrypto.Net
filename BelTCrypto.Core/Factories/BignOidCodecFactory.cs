using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика кодека идентификаторов объектов
/// (СТБ 34.101.45-2013, Приложение А).
/// </summary>
public static class BignOidCodecFactory
{
    /// <summary>Создаёт кодек идентификаторов объектов.</summary>
    public static IBignOidCodec Create() => new BignOidCodec();
}
