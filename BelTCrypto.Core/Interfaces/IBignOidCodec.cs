namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Кодек идентификаторов объектов в DER-представлении
/// (СТБ 34.101.45-2013, Приложение А, с учётом Поправки 1).
/// </summary>
public interface IBignOidCodec
{
    /// <summary>Кодирует OID из десятичной точечной записи.</summary>
    /// <param name="dottedOid">Не менее двух компонентов, разделённых точками.</param>
    /// <returns>Полное DER-представление OID.</returns>
    /// <exception cref="ArgumentNullException">Значение <paramref name="dottedOid"/> равно null.</exception>
    /// <exception cref="ArgumentException">Некорректная запись или компоненты OID.</exception>
    byte[] Encode(string dottedOid);

    /// <summary>Кодирует OID из последовательности компонентов.</summary>
    /// <param name="components">Не менее двух компонентов OID.</param>
    /// <returns>Полное DER-представление OID.</returns>
    /// <exception cref="ArgumentNullException">Значение <paramref name="components"/> равно null.</exception>
    /// <exception cref="ArgumentException">Некорректные компоненты OID.</exception>
    byte[] Encode(IReadOnlyList<uint> components);

    /// <summary>Строго декодирует одно каноническое DER-представление OID.</summary>
    /// <param name="derOid">Полное DER-представление без дополнительных байтов.</param>
    /// <returns>Компоненты OID.</returns>
    /// <exception cref="ArgumentException">Некорректное или неканоническое представление OID.</exception>
    uint[] Decode(ReadOnlySpan<byte> derOid);

    /// <summary>Строго декодирует DER-представление OID в точечную запись.</summary>
    /// <param name="derOid">Полное DER-представление без дополнительных байтов.</param>
    /// <returns>Десятичная точечная запись OID.</returns>
    /// <exception cref="ArgumentException">Некорректное или неканоническое представление OID.</exception>
    string DecodeToString(ReadOnlySpan<byte> derOid);
}
