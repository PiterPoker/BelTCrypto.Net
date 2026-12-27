using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика алгоритма генерации псевдослучайных чисел в режиме HMAC
/// (brng-hmac-hbelt, СТБ 34.101.47-2017, п. 6.3).
/// </summary>
public static class BrngHmacPrngFactory
{
    public static IBrngHmacPrng Create() =>
        new BrngHmacPrng(new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock()))));
}
