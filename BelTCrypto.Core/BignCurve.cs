using System.Numerics;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Эллиптическая кривая y² = x³ + ax + b над F_p (СТБ 34.101.45-2013, п. 4.2.4).
/// Сложение/удвоение — аффинные координаты по формулам стандарта; скалярное
/// умножение — якобиановы координаты с одной инверсией при возврате в аффинные.
/// </summary>
internal sealed class BignCurve : IBignCurve
{
    private readonly BignField _field;
    private readonly BigInteger _p;
    private readonly BigInteger _a;
    private readonly BigInteger _b;
    private readonly int _bytes;

    internal BignCurve(BignField field, BigInteger a, BigInteger b)
    {
        _field = field;
        _p = field.Modulus;
        _bytes = field.OperandBytes;

        if (a.Sign < 0 || a >= _p || b.Sign < 0 || b >= _p)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        // п. 4.2.4: сингулярная кривая (4a³ + 27b² ≡ 0 mod p) недопустима
        BigInteger discriminant = (4 * a * a % _p * a + 27 * b % _p * b) % _p;
        if (discriminant.IsZero)
            throw new ArgumentException("Кривая сингулярна: 4a³ + 27b² ≡ 0 (mod p).");

        _a = a;
        _b = b;
    }

    public bool IsOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        // п. 6.2.3: 0 < x, y < p и y² ≡ x³ + ax + b (mod p)
        if (x.Length != _bytes || y.Length != _bytes) return false;

        BigInteger xi = BignMath.FromLittleEndian(x);
        BigInteger yi = BignMath.FromLittleEndian(y);
        if (xi >= _p || yi >= _p) return false;

        return RightPart(xi) == yi * yi % _p;
    }

    public void Add(
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        ReadOnlySpan<byte> x2, ReadOnlySpan<byte> y2, bool infinity2,
        Span<byte> x3, Span<byte> y3, out bool infinity3)
    {
        BignPoint result = AddPoints(Point(x1, y1, infinity1), Point(x2, y2, infinity2));
        WriteResult(result, x3, y3, out infinity3);
    }

    public void Double(
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        Span<byte> x2, Span<byte> y2, out bool infinity2)
    {
        BignPoint p = Point(x1, y1, infinity1);
        BignPoint result = p.IsInfinity ? p : DoublePoint(p);
        WriteResult(result, x2, y2, out infinity2);
    }

    public void MultiplyScalar(
        ReadOnlySpan<byte> k,
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        Span<byte> x2, Span<byte> y2, out bool infinity2)
    {
        if (k.Length == 0)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        BignPoint result = MultiplyScalar(BignMath.FromLittleEndian(k), Point(x1, y1, infinity1));
        WriteResult(result, x2, y2, out infinity2);
    }

    internal BignPoint AddPoints(BignPoint p1, BignPoint p2)
    {
        // Нейтральный элемент (п. 4.2.4, правило 1)
        if (p1.IsInfinity) return p2;
        if (p2.IsInfinity) return p1;

        if (p1.X == p2.X)
        {
            // P + (-P) = O
            if (BignMath.Mod(p1.Y + p2.Y, _p).IsZero) return BignPoint.Infinity;

            // P == Q: удвоение
            return DoublePoint(p1);
        }

        // λ = (y₂ - y₁) / (x₂ - x₁) (п. 4.2.4)
        BigInteger lambda = BignMath.Mod(p2.Y - p1.Y, _p)
            * BigInteger.ModPow(BignMath.Mod(p2.X - p1.X, _p), _p - 2, _p) % _p;
        return SumFromLambda(lambda, p1.X, p1.Y, p2.X);
    }

    internal BignPoint DoublePoint(BignPoint p)
    {
        if (p.IsInfinity || p.Y.IsZero) return BignPoint.Infinity;

        // λ = (3x₁² + a) / (2y₁) (п. 4.2.4)
        BigInteger lambda = (3 * p.X % _p * p.X + _a) % _p
            * BigInteger.ModPow(2 * p.Y % _p, _p - 2, _p) % _p;
        return SumFromLambda(BignMath.Mod(lambda, _p), p.X, p.Y, p.X);
    }

    internal BignPoint MultiplyScalar(BigInteger k, BignPoint point)
    {
        if (point.IsInfinity || k.IsZero) return BignPoint.Infinity;

        // Якобиановы координаты: точка на бесконечности кодируется Z = 0
        (BigInteger X, BigInteger Y, BigInteger Z) result = (BigInteger.Zero, BigInteger.One, BigInteger.Zero);
        (BigInteger X, BigInteger Y, BigInteger Z) addend = (point.X, point.Y, BigInteger.One);

        int bits = (int)k.GetBitLength();
        for (int i = bits - 1; i >= 0; i--)
        {
            result = JacobianDouble(result);
            if (((k >> i) & BigInteger.One).IsOne) result = JacobianAdd(result, addend);
        }

        if (result.Z.IsZero) return BignPoint.Infinity;

        // Возврат в аффинные координаты: одна инверсия Z
        BigInteger zInv = BigInteger.ModPow(result.Z, _p - 2, _p);
        BigInteger zInv2 = zInv * zInv % _p;
        return BignPoint.FromAffine(result.X * zInv2 % _p, result.Y * zInv2 % _p * zInv % _p);
    }

    private BigInteger RightPart(BigInteger x) => (x * x % _p * x + _a * x + _b) % _p;

    private BignPoint SumFromLambda(BigInteger lambda, BigInteger x1, BigInteger y1, BigInteger x2)
    {
        // x₃ = λ² - x₁ - x₂; y₃ = (x₁ - x₃)λ - y₁ (п. 4.2.4)
        BigInteger x3 = BignMath.Mod(lambda * lambda - x1 - x2, _p);
        BigInteger y3 = BignMath.Mod(lambda * BignMath.Mod(x1 - x3, _p) - y1, _p);
        return BignPoint.FromAffine(x3, y3);
    }

    private (BigInteger X, BigInteger Y, BigInteger Z) JacobianDouble((BigInteger X, BigInteger Y, BigInteger Z) p)
    {
        if (p.Z.IsZero) return p;

        BigInteger yy = p.Y * p.Y % _p;
        BigInteger s = 4 * p.X % _p * yy % _p;
        BigInteger z4 = p.Z * p.Z % _p;
        z4 = z4 * z4 % _p;
        BigInteger m = (3 * p.X % _p * p.X + _a * z4) % _p;

        BigInteger x3 = BignMath.Mod(m * m - 2 * s, _p);
        BigInteger y3 = BignMath.Mod(m * BignMath.Mod(s - x3, _p) - 8 * yy % _p * yy, _p);
        BigInteger z3 = 2 * p.Y % _p * p.Z % _p;

        return (x3, y3, z3);
    }

    private (BigInteger X, BigInteger Y, BigInteger Z) JacobianAdd(
        (BigInteger X, BigInteger Y, BigInteger Z) p, (BigInteger X, BigInteger Y, BigInteger Z) q)
    {
        // Сложение якобиановой точки с аффинной (Z₂ = 1)
        if (p.Z.IsZero) return q;

        BigInteger z1z1 = p.Z * p.Z % _p;
        BigInteger u2 = q.X * z1z1 % _p;
        BigInteger s2 = q.Y * p.Z % _p * z1z1 % _p;
        BigInteger h = BignMath.Mod(u2 - p.X, _p);
        BigInteger r = 2 * BignMath.Mod(s2 - p.Y, _p) % _p;

        if (h.IsZero)
        {
            return BignMath.Mod(r, _p).IsZero ? JacobianDouble(p) : (BigInteger.Zero, BigInteger.One, BigInteger.Zero);
        }

        BigInteger hh = h * h % _p;
        BigInteger i = 4 * hh % _p;
        BigInteger j = h * i % _p;
        BigInteger v = p.X * i % _p;

        BigInteger x3 = BignMath.Mod(r * r - j - 2 * v, _p);
        BigInteger y3 = BignMath.Mod(r * BignMath.Mod(v - x3, _p) - 2 * p.Y % _p * j, _p);
        BigInteger z3 = BignMath.Mod((p.Z + h) * (p.Z + h) % _p - z1z1 - hh, _p);

        return (x3, y3, z3);
    }

    private BignPoint Point(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, bool infinity)
    {
        if (infinity) return BignPoint.Infinity;

        if (x.Length != _bytes || y.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        BigInteger xi = BignMath.FromLittleEndian(x);
        BigInteger yi = BignMath.FromLittleEndian(y);
        if (xi >= _p || yi >= _p || RightPart(xi) != yi * yi % _p)
            throw new ArgumentException("Точка не принадлежит кривой.");

        return BignPoint.FromAffine(xi, yi);
    }

    private void WriteResult(BignPoint result, Span<byte> x, Span<byte> y, out bool infinity)
    {
        if (x.Length != _bytes || y.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        if (result.IsInfinity)
        {
            x.Clear();
            y.Clear();
            infinity = true;
            return;
        }

        BignMath.ToLittleEndian(result.X, x);
        BignMath.ToLittleEndian(result.Y, y);
        infinity = false;
    }
}
