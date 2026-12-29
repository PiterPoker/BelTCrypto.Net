using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика алгоритма генерации псевдослучайных чисел в режиме счётчика
/// (brng-ctr-hbelt, СТБ 34.101.47-2017, п. 6.2).
/// </summary>
public static class BrngCtrFactory
{
    public static IBrngCtr Create() => new BrngCtr(new BelTHash(new BelTCompressor(new BelTBlock())));
}
