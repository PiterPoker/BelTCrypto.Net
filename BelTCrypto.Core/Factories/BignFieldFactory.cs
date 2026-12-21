using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика контекстов конечного поля F_p для механизмов bign
/// (СТБ 34.101.45-2013, п. 5.3).
/// </summary>
public static class BignFieldFactory
{
    /// <summary>
    /// Создаёт поле F_p по модулю p (little-endian, 256, 384 или 512 бит,
    /// простое, p ≡ 3 mod 4).
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Модуль не является простым числом длины 256, 384 или 512 бит, сравнимым с 3 по модулю 4.
    /// </exception>
    public static IBignField Create(ReadOnlySpan<byte> p)
    {
        if (p.Length is not (32 or 48 or 64))
            throw new ArgumentException(
                "Модуль p должен быть простым числом длиной 256, 384 или 512 бит, сравнимым с 3 по модулю 4.");

        BignField field = new(BignMath.FromLittleEndian(p));
        if (field.ModulusLengthBits != p.Length * 8)
            throw new ArgumentException(
                "Модуль p должен быть простым числом длиной 256, 384 или 512 бит, сравнимым с 3 по модулю 4.");

        return field;
    }
}
