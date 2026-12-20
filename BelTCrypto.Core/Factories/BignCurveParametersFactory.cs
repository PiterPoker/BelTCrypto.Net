using System.Diagnostics.CodeAnalysis;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика стандартных параметров эллиптических кривых bign
/// (СТБ 34.101.45-2013, Приложение Б.1–Б.3).
/// </summary>
public static class BignCurveParametersFactory
{
    /// <summary>
    /// Возвращает неизменяемые параметры встроенной кривой.
    /// </summary>
    /// <exception cref="ArgumentException">Неизвестное значение <paramref name="curve"/> (CURVE-001).</exception>
    public static BignCurveParameters Get(BignNamedCurve curve)
    {
        if (!BignCurveRegistry.TryGet(curve, out BignCurveParameters? parameters))
            throw new ArgumentException(BignValidation.Curve001UnknownNamedCurve, nameof(curve));

        return parameters;
    }

    /// <summary>
    /// Возвращает параметры кривой по имени без учёта регистра:
    /// "bign-curve256v1", "bign-curve384v1", "bign-curve512v1".
    /// </summary>
    /// <exception cref="ArgumentNullException">Имя равно null.</exception>
    /// <exception cref="ArgumentException">Кривая с указанным именем не найдена (CURVE-002).</exception>
    public static BignCurveParameters GetByName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!BignCurveRegistry.TryGetByName(name, out BignCurveParameters? parameters))
            throw new ArgumentException(BignValidation.Curve002UnknownCurve, nameof(name));

        return parameters;
    }

    /// <summary>
    /// Возвращает параметры кривой по 12-байтному DER OID:
    /// 060A2A7000020022652D0301, 060A2A7000020022652D0302 или 060A2A7000020022652D0303.
    /// </summary>
    /// <exception cref="ArgumentException">Кривая с указанным OID не найдена (CURVE-002).</exception>
    public static BignCurveParameters GetByOid(ReadOnlySpan<byte> derOid)
    {
        if (!BignCurveRegistry.TryGetByOid(derOid, out BignCurveParameters? parameters))
            throw new ArgumentException(BignValidation.Curve002UnknownCurve, nameof(derOid));

        return parameters;
    }

    /// <summary>
    /// Пытается найти встроенную кривую по имени без учёта регистра.
    /// Возвращает false при неизвестном или null-имени без выброса исключения.
    /// </summary>
    public static bool TryGetByName(string name, [NotNullWhen(true)] out BignCurveParameters? parameters)
        => BignCurveRegistry.TryGetByName(name, out parameters);

    /// <summary>
    /// Пытается найти встроенную кривую по DER OID.
    /// Возвращает false при неизвестном или пустом идентификаторе без выброса исключения.
    /// </summary>
    public static bool TryGetByOid(ReadOnlySpan<byte> derOid, [NotNullWhen(true)] out BignCurveParameters? parameters)
        => BignCurveRegistry.TryGetByOid(derOid, out parameters);
}
