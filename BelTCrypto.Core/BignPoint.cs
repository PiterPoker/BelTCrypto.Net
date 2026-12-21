using System.Numerics;

namespace BelTCrypto.Core;

/// <summary>
/// Точка эллиптической кривой в аффинных координатах (внутреннее представление
/// для механизмов bign, СТБ 34.101.45-2013, п. 4.2.4).
/// </summary>
internal readonly struct BignPoint
{
    internal static BignPoint Infinity { get; } = new(true, BigInteger.Zero, BigInteger.Zero);

    internal static BignPoint FromAffine(BigInteger x, BigInteger y) => new(false, x, y);

    private BignPoint(bool isInfinity, BigInteger x, BigInteger y)
    {
        IsInfinity = isInfinity;
        X = x;
        Y = y;
    }

    internal bool IsInfinity { get; }

    internal BigInteger X { get; }

    internal BigInteger Y { get; }
}
