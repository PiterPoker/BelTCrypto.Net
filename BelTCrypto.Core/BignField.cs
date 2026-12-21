using System.Numerics;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Реализация конечного поля F_p для механизмов bign (СТБ 34.101.45-2013, п. 5.3).
/// Проверки битовой длины выполняет фабрика; конструктор проверяет простоту и
/// сравнимость модуля с 3 по модулю 4.
/// </summary>
internal sealed class BignField : IBignField
{
    private readonly BigInteger _p;
    private readonly int _bytes;
    private readonly BigInteger _pPlus1Over4;
    private readonly BigInteger _pMinus1Over2;

    internal BignField(BigInteger p)
    {
        if (p <= 3 || p % 4 != 3 || !BignMath.IsProbablePrime(p))
            throw new ArgumentException(
                "Модуль p должен быть простым числом, сравнимым с 3 по модулю 4.");

        _p = p;
        _bytes = (int)((p.GetBitLength() + 7) / 8);
        _pPlus1Over4 = (p + 1) >> 2;
        _pMinus1Over2 = (p - 1) >> 1;
    }

    public int ModulusLengthBits => (int)_p.GetBitLength();

    internal int OperandBytes => _bytes;

    internal BigInteger Modulus => _p;

    public void Add(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w)
        => ToBytesLE(BignMath.Mod(Operand(x) + Operand(y), _p), w);

    public void Sub(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w)
        => ToBytesLE(BignMath.Mod(Operand(x) - Operand(y), _p), w);

    public void Mul(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w)
        => ToBytesLE(Operand(x) * Operand(y) % _p, w);

    public void Reduce(ReadOnlySpan<byte> x, Span<byte> w)
    {
        if (x.Length > 2 * _bytes)
            throw new ArgumentException($"Операнд должен быть не более {2 * _bytes} байт.");
        if (w.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        ToBytesLE(BignMath.Mod(BignMath.FromLittleEndian(x), _p), w);
    }

    public void Negate(ReadOnlySpan<byte> x, Span<byte> w)
    {
        BigInteger xi = Operand(x);
        ToBytesLE(xi.IsZero ? BigInteger.Zero : _p - xi, w);
    }

    public void Invert(ReadOnlySpan<byte> x, Span<byte> w)
    {
        BigInteger xi = Operand(x);
        if (xi.IsZero)
            throw new ArgumentException("Деление на ноль в поле F_p.");

        if (w.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        ToBytesLE(BigInteger.ModPow(xi, _p - 2, _p), w);
    }

    public bool Sqrt(ReadOnlySpan<byte> x, Span<byte> w)
    {
        BigInteger xi = Operand(x);
        if (w.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        // п. 5.3: sqrt(u) = u^((p + 1) / 4) mod p
        BigInteger root = BignMath.Sqrt(xi, _p, _pPlus1Over4);
        if (root * root % _p != xi)
            return false;

        ToBytesLE(root, w);
        return true;
    }

    public bool IsQuadraticResidue(ReadOnlySpan<byte> x)
    {
        BigInteger xi = Operand(x);
        if (xi.IsZero) return true;

        return BignMath.Legendre(xi, _p, _pMinus1Over2).IsOne;
    }

    private BigInteger Operand(ReadOnlySpan<byte> x)
    {
        if (x.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        BigInteger value = BignMath.FromLittleEndian(x);
        if (value >= _p)
            throw new ArgumentException("Операнд должен принадлежать диапазону [0, p-1].");

        return value;
    }

    private void ToBytesLE(BigInteger value, Span<byte> w)
    {
        if (w.Length != _bytes)
            throw new ArgumentException($"Операнд должен быть {_bytes} байт (2l бит).");

        BignMath.ToLittleEndian(value, w);
    }
}
