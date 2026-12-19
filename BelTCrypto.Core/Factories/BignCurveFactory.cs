using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика эллиптических кривых y² = x³ + ax + b для механизмов bign
/// (СТБ 34.101.45-2013, п. 4.2.4).
/// </summary>
public static class BignCurveFactory
{
    /// <summary>
    /// Создаёт кривую над полем <paramref name="field"/> с коэффициентами
    /// a, b (little-endian, длина 2l / 8 байт каждый).
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Коэффициенты вне [0, p) либо кривая сингулярна (4a³ + 27b² ≡ 0 mod p).
    /// </exception>
    public static IBignCurve Create(IBignField field, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (field is not BignField concrete)
            throw new ArgumentException("Поле должно быть создано через BignFieldFactory.");

        int bytes = concrete.OperandBytes;
        if (a.Length != bytes || b.Length != bytes)
            throw new ArgumentException($"Операнд должен быть {bytes} байт (2l бит).");

        return new BignCurve(concrete, BignMath.FromLittleEndian(a), BignMath.FromLittleEndian(b));
    }
}
