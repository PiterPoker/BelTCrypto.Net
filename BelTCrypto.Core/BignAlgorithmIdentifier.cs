namespace BelTCrypto.Core;

/// <summary>
/// Неизменяемая модель AlgorithmIdentifier (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public sealed class BignAlgorithmIdentifier
{
    /// <summary>Создаёт идентификатор алгоритма и проверяет допустимый вариант параметров.</summary>
    /// <param name="algorithmOid">Каноническая точечная запись OID алгоритма.</param>
    /// <param name="parameters">Параметры, соответствующие алгоритму.</param>
    public BignAlgorithmIdentifier(string algorithmOid, BignAlgorithmParameters parameters)
    {
        if (algorithmOid is null)
            throw new ArgumentNullException(nameof(algorithmOid), "ASN-001: OID алгоритма не задан.");
        if (parameters is null)
            throw new ArgumentNullException(nameof(parameters), "ASN-001: Параметры алгоритма не заданы.");
        if (algorithmOid.Length == 0)
            throw new ArgumentException("ASN-001: OID алгоритма не задан.", nameof(algorithmOid));

        bool compatible = algorithmOid switch
        {
            BignOids.WithHspec or BignOids.IbsWithHspec => parameters.Kind == BignAlgorithmParameterKind.HashOid,
            BignOids.WithHbelt or BignOids.KeyTransport or BignOids.IbsWithHbelt =>
                parameters.Kind == BignAlgorithmParameterKind.Null,
            BignOids.PublicKey => parameters.Kind == BignAlgorithmParameterKind.DomainParameters,
            _ => throw new ArgumentException("ASN-006: Неизвестный или неподдерживаемый OID алгоритма.", nameof(algorithmOid))
        };
        if (!compatible)
            throw new ArgumentException("ASN-007: Вариант параметров несовместим с алгоритмом.", nameof(parameters));

        AlgorithmOid = algorithmOid;
        Parameters = parameters;
    }

    /// <summary>OID алгоритма в десятичной точечной записи.</summary>
    public string AlgorithmOid { get; }

    /// <summary>Параметры алгоритма.</summary>
    public BignAlgorithmParameters Parameters { get; }
}

internal static class BignOids
{
    internal const string WithHspec = "1.2.112.0.2.0.34.101.45.11";
    internal const string WithHbelt = "1.2.112.0.2.0.34.101.45.12";
    internal const string PublicKey = "1.2.112.0.2.0.34.101.45.2.1";
    internal const string KeyTransport = "1.2.112.0.2.0.34.101.45.41";
    internal const string IbsWithHspec = "1.2.112.0.2.0.34.101.45.71";
    internal const string IbsWithHbelt = "1.2.112.0.2.0.34.101.45.72";
    internal const string Curve256 = "1.2.112.0.2.0.34.101.45.3.1";
    internal const string Curve384 = "1.2.112.0.2.0.34.101.45.3.2";
    internal const string Curve512 = "1.2.112.0.2.0.34.101.45.3.3";
    internal const string PrimeField = "1.2.112.0.2.0.34.101.45.4.1";
    internal const string BeltHash = "1.2.112.0.2.0.34.101.31.81";
}
