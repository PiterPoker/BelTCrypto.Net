using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>
/// DER-кодек идентификаторов алгоритмов brng
/// (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// Использует <see cref="BignOidCodec"/> как примитив кодирования/декодирования DER.
/// </summary>
internal sealed class BrngOidCodec : IBrngOidCodec
{
    /// <summary>Корневой OID модуля brng.</summary>
    internal const string BrngRootOid = "1.2.112.0.2.0.34.101.47";

    private static readonly string[] Dotted =
    [
        "1.2.112.0.2.0.34.101.47.11",   // HmacHspec
        "1.2.112.0.2.0.34.101.47.12",   // HmacHbelt
        "1.2.112.0.2.0.34.101.47.21",   // BrngCtrHspec
        "1.2.112.0.2.0.34.101.47.22",   // BrngCtrHbelt
        "1.2.112.0.2.0.34.101.47.23",   // BrngCtrStb11761
        "1.2.112.0.2.0.34.101.47.31",   // BrngHmacHspec
        "1.2.112.0.2.0.34.101.47.32",   // BrngHmacHbelt
        "1.2.112.0.2.0.34.101.47.111",  // HotpHspec
        "1.2.112.0.2.0.34.101.47.112",  // HotpHbelt
        "1.2.112.0.2.0.34.101.47.121",  // TotpHspec
        "1.2.112.0.2.0.34.101.47.122",  // TotpHbelt
        "1.2.112.0.2.0.34.101.47.131",  // OcraHspec
        "1.2.112.0.2.0.34.101.47.132",  // OcraHbelt
    ];

    private readonly BignOidCodec _derPrimitive = new();

    public byte[] Encode(string dottedOid)
    {
        ArgumentNullException.ThrowIfNull(dottedOid);
        try
        {
            return _derPrimitive.Encode(dottedOid);
        }
        catch (ArgumentException ex)
        {
            throw Error(ex.Message);
        }
    }

    public string Decode(ReadOnlySpan<byte> der)
    {
        try
        {
            return _derPrimitive.DecodeToString(der);
        }
        catch (ArgumentException ex)
        {
            throw Error(ex.Message);
        }
    }

    public string DottedOf(BrngAlgorithmId id) => id switch
    {
        BrngAlgorithmId.HmacHspec => Dotted[0],
        BrngAlgorithmId.HmacHbelt => Dotted[1],
        BrngAlgorithmId.BrngCtrHspec => Dotted[2],
        BrngAlgorithmId.BrngCtrHbelt => Dotted[3],
        BrngAlgorithmId.BrngCtrStb11761 => Dotted[4],
        BrngAlgorithmId.BrngHmacHspec => Dotted[5],
        BrngAlgorithmId.BrngHmacHbelt => Dotted[6],
        BrngAlgorithmId.HotpHspec => Dotted[7],
        BrngAlgorithmId.HotpHbelt => Dotted[8],
        BrngAlgorithmId.TotpHspec => Dotted[9],
        BrngAlgorithmId.TotpHbelt => Dotted[10],
        BrngAlgorithmId.OcraHspec => Dotted[11],
        BrngAlgorithmId.OcraHbelt => Dotted[12],
        _ => throw Error($"Неизвестный идентификатор алгоритма brng: {id}."),
    };

    public BrngAlgorithmId IdOf(string dottedOid)
    {
        ArgumentNullException.ThrowIfNull(dottedOid);
        for (int i = 0; i < Dotted.Length; i++)
        {
            if (string.Equals(Dotted[i], dottedOid, StringComparison.Ordinal))
                return (BrngAlgorithmId)int.Parse(dottedOid[(dottedOid.LastIndexOf('.') + 1)..],
                    System.Globalization.CultureInfo.InvariantCulture);
        }

        throw Error($"Неизвестный OID алгоритма brng: \"{dottedOid}\".");
    }

    private static ArgumentException Error(string message) => new($"BRNG-013: {message}");
}
