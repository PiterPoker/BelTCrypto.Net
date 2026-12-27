using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика DER-кодека идентификаторов алгоритмов brng
/// (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// </summary>
public static class BrngOidFactory
{
    /// <summary>Создаёт DER-кодек идентификаторов алгоритмов brng.</summary>
    public static IBrngOidCodec Create() => new BrngOidCodec();
}
