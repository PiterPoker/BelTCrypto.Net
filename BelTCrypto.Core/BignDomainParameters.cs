namespace BelTCrypto.Core;

/// <summary>Вариант представления DomainParameters.</summary>
public enum BignDomainParameterKind
{
    /// <summary>Явно заданные параметры кривой.</summary>
    Specified,
    /// <summary>OID именованной кривой.</summary>
    Named,
    /// <summary>Параметры наследуются из внешнего источника.</summary>
    Implicit
}

/// <summary>
/// Неизменяемая модель DomainParameters (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public sealed class BignDomainParameters
{
    private BignDomainParameters(BignDomainParameterKind kind, BignCurveParameters? parameters, string? namedCurveOid)
    {
        Kind = kind;
        Parameters = parameters;
        NamedCurveOid = namedCurveOid;
    }

    /// <summary>Создаёт вариант specified.</summary>
    public static BignDomainParameters Specified(BignCurveParameters parameters)
    {
        if (parameters is null)
            throw new ArgumentNullException(nameof(parameters), "ASN-001: Явные параметры кривой не заданы.");
        return new BignDomainParameters(BignDomainParameterKind.Specified, parameters, null);
    }

    /// <summary>Создаёт вариант named для одной из трёх стандартных кривых.</summary>
    public static BignDomainParameters Named(string namedCurveOid)
    {
        if (namedCurveOid is null)
            throw new ArgumentNullException(nameof(namedCurveOid), "ASN-001: OID именованной кривой не задан.");
        if (namedCurveOid is not (BignOids.Curve256 or BignOids.Curve384 or BignOids.Curve512))
            throw new ArgumentException("ASN-008: Неизвестный OID именованной кривой.", nameof(namedCurveOid));
        return new BignDomainParameters(BignDomainParameterKind.Named, null, namedCurveOid);
    }

    /// <summary>Вариант implicit без дополнительных полей.</summary>
    public static BignDomainParameters Implicit { get; } = new(BignDomainParameterKind.Implicit, null, null);

    /// <summary>Выбранный вариант.</summary>
    public BignDomainParameterKind Kind { get; }

    /// <summary>Явные параметры кривой либо null.</summary>
    public BignCurveParameters? Parameters { get; }

    /// <summary>OID именованной кривой либо null.</summary>
    public string? NamedCurveOid { get; }
}
