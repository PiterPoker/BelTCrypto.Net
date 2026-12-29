namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Кодек идентификаторов объектов алгоритмов brng в DER-представлении
/// (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// </summary>
public interface IBrngOidCodec
{
    /// <summary>Кодирует OID из десятичной точечной записи в полное каноническое DER-представление.</summary>
    /// <param name="dottedOid">Не менее двух компонентов, разделённых точками.</param>
    /// <returns>Полное DER-представление OID (тег 0x06, минимальные формы длины).</returns>
    /// <exception cref="ArgumentNullException">Значение <paramref name="dottedOid"/> равно null.</exception>
    /// <exception cref="ArgumentException">Некорректная запись OID (BRNG-013).</exception>
    byte[] Encode(string dottedOid);

    /// <summary>Строго декодирует одно каноническое DER-представление OID в точечную запись.</summary>
    /// <param name="der">Полное DER-представление без дополнительных байтов.</param>
    /// <returns>Десятичная точечная запись OID.</returns>
    /// <exception cref="ArgumentException">Некорректное или неканоническое представление OID (BRNG-013).</exception>
    string Decode(ReadOnlySpan<byte> der);

    /// <summary>Возвращает OID алгоритма в десятичной точечной записи.</summary>
    /// <param name="id">Идентификатор алгоритма brng.</param>
    /// <returns>OID вида «1.2.112.0.2.0.34.101.47.{номер}».</returns>
    string DottedOf(BrngAlgorithmId id);

    /// <summary>Определяет идентификатор алгоритма по OID в точечной записи.</summary>
    /// <param name="dottedOid">OID одного из 13 алгоритмов модуля brng-module-v2.asn.</param>
    /// <returns>Идентификатор алгоритма.</returns>
    /// <exception cref="ArgumentNullException">Значение <paramref name="dottedOid"/> равно null.</exception>
    /// <exception cref="ArgumentException">Неизвестный или некорректный OID (BRNG-013).</exception>
    BrngAlgorithmId IdOf(string dottedOid);
}
