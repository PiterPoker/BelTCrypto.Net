using System.Numerics;
using System.Runtime.CompilerServices;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// Вычисленный контекст эллиптической кривой bign: параметры, поле F_p,
/// кривая и порядок группы q. Экземпляры кэшируются по ссылке на неизменяемые
/// параметры <see cref="BignCurveParameters"/> без повторного теста Миллера—Рабина.
/// </summary>
internal sealed class BignCurveContext
{
    private static readonly ConditionalWeakTable<BignCurveParameters, BignCurveContext> Cache = new();

    internal BignCurveContext(
        BignCurveParameters parameters,
        IBignField field,
        IBignCurve curve,
        BigInteger order)
    {
        Parameters = parameters;
        Field = field;
        Curve = curve;
        Order = order;
    }

    /// <summary>Параметры кривой, для которых построен контекст.</summary>
    public BignCurveParameters Parameters { get; }

    /// <summary>Конечное поле F_p (СТБ 34.101.45-2013, п. 5.3).</summary>
    public IBignField Field { get; }

    /// <summary>Эллиптическая кривая y² = x³ + ax + b (п. 4.2.4).</summary>
    public IBignCurve Curve { get; }

    /// <summary>Порядок группы q как беззнаковое целое.</summary>
    public BigInteger Order { get; }

    /// <summary>
    /// Возвращает контекст из кэша либо строит его однократно для данного экземпляра параметров.
    /// </summary>
    /// <exception cref="ArgumentException">Параметры математически некорректны (не простой модуль, сингулярная кривая и т.п.).</exception>
    public static BignCurveContext GetOrCreate(BignCurveParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        return Cache.GetValue(parameters, static p => CreateCore(p));
    }

    /// <summary>
    /// Возвращает контекст кривой. Исключения математического ядра
    /// (<see cref="ArgumentException"/>) не перехватываются и не кэшируются.
    /// </summary>
    public static bool TryGet(BignCurveParameters parameters, out BignCurveContext? context)
    {
        context = null;
        if (parameters is null)
            return false;

        if (Cache.TryGetValue(parameters, out context))
            return true;

        context = GetOrCreate(parameters);
        return true;
    }

    private static BignCurveContext CreateCore(BignCurveParameters parameters)
    {
        IBignField field = BignFieldFactory.Create(parameters.P);
        IBignCurve curve = BignCurveFactory.Create(field, parameters.A, parameters.B);
        return new BignCurveContext(parameters, field, curve, BignMath.FromLittleEndian(parameters.Q));
    }
}
