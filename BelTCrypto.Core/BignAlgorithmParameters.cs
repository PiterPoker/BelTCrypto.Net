namespace BelTCrypto.Core;

/// <summary>Вариант параметров AlgorithmIdentifier.</summary>
public enum BignAlgorithmParameterKind
{
    /// <summary>Параметры отсутствуют.</summary>
    Absent,
    /// <summary>Параметры имеют значение NULL.</summary>
    Null,
    /// <summary>Задан OID хэш-функции.</summary>
    HashOid,
    /// <summary>Заданы параметры области определения.</summary>
    DomainParameters
}

/// <summary>
/// Закрытая неизменяемая модель параметров AlgorithmIdentifier.
/// </summary>
public sealed class BignAlgorithmParameters
{
    private BignAlgorithmParameters(BignAlgorithmParameterKind kind, string? hashOid, BignDomainParameters? domainParameters)
    {
        Kind = kind;
        HashOid = hashOid;
        DomainParameters = domainParameters;
    }

    /// <summary>Отсутствующие параметры.</summary>
    public static BignAlgorithmParameters Absent { get; } = new(BignAlgorithmParameterKind.Absent, null, null);

    /// <summary>Параметры NULL.</summary>
    public static BignAlgorithmParameters Null { get; } = new(BignAlgorithmParameterKind.Null, null, null);

    /// <summary>Создаёт параметры с OID хэш-функции.</summary>
    public static BignAlgorithmParameters FromHashOid(string hashOid)
    {
        if (hashOid is null)
            throw new ArgumentNullException(nameof(hashOid), "ASN-001: OID хэш-функции не задан.");
        if (hashOid.Length == 0)
            throw new ArgumentException("ASN-001: OID хэш-функции не задан.", nameof(hashOid));
        return new BignAlgorithmParameters(BignAlgorithmParameterKind.HashOid, hashOid, null);
    }

    /// <summary>Создаёт параметры с DomainParameters.</summary>
    public static BignAlgorithmParameters FromDomainParameters(BignDomainParameters domainParameters)
    {
        if (domainParameters is null)
            throw new ArgumentNullException(nameof(domainParameters), "ASN-001: DomainParameters не заданы.");
        return new BignAlgorithmParameters(BignAlgorithmParameterKind.DomainParameters, null, domainParameters);
    }

    /// <summary>Выбранный вариант.</summary>
    public BignAlgorithmParameterKind Kind { get; }

    /// <summary>OID хэш-функции либо null для других вариантов.</summary>
    public string? HashOid { get; }

    /// <summary>Параметры кривой либо null для других вариантов.</summary>
    public BignDomainParameters? DomainParameters { get; }
}
