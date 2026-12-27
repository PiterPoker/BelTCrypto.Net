using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика алгоритма выработки имитовставки в режиме HMAC (hmac-hbelt, СТБ 34.101.47-2017, п. 6.1).
/// </summary>
public static class BrngHmacFactory
{
    public static IBrngHmac Create() => new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock())));
}
