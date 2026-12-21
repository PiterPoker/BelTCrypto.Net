using System.Diagnostics.CodeAnalysis;

namespace BelTCrypto.Core;

/// <summary>
/// Реестр стандартных наборов параметров эллиптических кривых bign
/// (СТБ 34.101.45-2013, Приложение Б.1–Б.3). Все константы заданы в
/// little-endian представлении; контексты кривых инициализируются лениво
/// и потокобезопасно в режиме ExecutionAndPublication.
/// </summary>
internal static class BignCurveRegistry
{
    internal const string Curve256V1Name = "bign-curve256v1";
    internal const string Curve384V1Name = "bign-curve384v1";
    internal const string Curve512V1Name = "bign-curve512v1";

    // bign-curve256v1 (l = 128, n = 32 байта), таблица Б.1
    private const string Curve256V1P =
        "43FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve256V1A =
        "40FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve256V1B =
        "F1039CD6 6B7D2EB2 53928B97 6950F54C BEFBD8E4 AB3AC1D2 EDA8F315 156CCE77";
    private const string Curve256V1Seed = "5E380100 00000000";
    private const string Curve256V1Gy =
        "936A5104 18CF291E 52F608C4 66399178 5D83D651 A3C9E45C 9FD616FB 3CFCF76B";
    private const string Curve256V1Q =
        "07663D26 99BF5A7E FC4DFB0D D68E5CD9 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve256V1OidHex = "060A2A7000020022652D0301";

    // bign-curve384v1 (l = 192, n = 48 байт), таблица Б.2
    private const string Curve384V1P =
        "C3FEFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve384V1A =
        "C0FEFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve384V1B =
        "64BF7368 23FCA7BC 7CBDCEF3 F0E2BD14 3A2E71E9 F96A21A6 96B1FB0F BB482771 " +
        "D2345D65 AB5A0733 20EF9C95 E1DF753C";
    private const string Curve384V1Seed = "23AF0000 00000000";
    private const string Curve384V1Gy =
        "51C433F7 31CB5EEA F9422A6B 273E4084 55D3B166 9EE74905 A0FF86DC 119A723A " +
        "89BF2D43 7E113063 9E9E2EA8 2482435D";
    private const string Curve384V1Q =
        "B7A70CF3 3FDCB73D 0AFFA4A6 E7DA4680 BB7BAF73 03C4CC6C FEFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve384V1OidHex = "060A2A7000020022652D0302";

    // bign-curve512v1 (l = 256, n = 64 байта), таблица Б.3
    private const string Curve512V1P =
        "C7FDFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve512V1A =
        "C4FDFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve512V1B =
        "909C13D6 98693409 7AA2493A 272286EA 43A2AC87 8C003329 955E24C4 B5DC1127 " +
        "88B0ADDA E313CE17 51255DDD EEA9C65B 8958FD60 6A5D8CD8 438C3B93 4459B46C";
    private const string Curve512V1Seed = "AE170200 00000000";
    private const string Curve512V1Gy =
        "BDEDEFCE 6FAE92B7 040D4CC9 B983AA67 6122E8EE 957377FF D26FFA0E E2DD7369 " +
        "DACACC00 1BF8EDD2 E2BC61B3 B341ABB0 AB8FD1A0 F7E682B1 817603E4 7AFF26A8";
    private const string Curve512V1Q =
        "F18E060D 49ADFFDC 32DF5695 E5CA1B36 F413212E B0EB6BF2 4E009801 2C09C0B2 " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string Curve512V1OidHex = "060A2A7000020022652D0303";

    private static readonly byte[] Curve256V1OidBytes = Convert.FromHexString(Curve256V1OidHex);
    private static readonly byte[] Curve384V1OidBytes = Convert.FromHexString(Curve384V1OidHex);
    private static readonly byte[] Curve512V1OidBytes = Convert.FromHexString(Curve512V1OidHex);

    private static readonly Lazy<BignCurveContext> Curve256V1Context = new(() => CreateContext(
        Curve256V1Name, 128, Curve256V1P, Curve256V1A, Curve256V1B,
        Curve256V1Seed, Curve256V1Gy, Curve256V1Q, Curve256V1OidBytes));

    private static readonly Lazy<BignCurveContext> Curve384V1Context = new(() => CreateContext(
        Curve384V1Name, 192, Curve384V1P, Curve384V1A, Curve384V1B,
        Curve384V1Seed, Curve384V1Gy, Curve384V1Q, Curve384V1OidBytes));

    private static readonly Lazy<BignCurveContext> Curve512V1Context = new(() => CreateContext(
        Curve512V1Name, 256, Curve512V1P, Curve512V1A, Curve512V1B,
        Curve512V1Seed, Curve512V1Gy, Curve512V1Q, Curve512V1OidBytes));

    /// <summary>
    /// Самопроверка bign-valec (СТБ 34.101.45-2013, п. 6.1.4) встроенных констант
    /// Прил. Б (включая q·G = O). Выполняется однократно при ленивой инициализации
    /// контекста каждой кривой; BignEcParametersService не имеет статического состояния,
    /// поэтому циклической инициализации типов не возникает.
    /// </summary>
    internal static Func<BignCurveParameters, bool>? SelfCheckValidator { get; set; }
        = BignEcParametersService.ValidateParameters;

    internal static bool TryGet(BignNamedCurve curve, [NotNullWhen(true)] out BignCurveParameters? parameters)
    {
        Lazy<BignCurveContext>? entry = curve switch
        {
            BignNamedCurve.Curve256V1 => Curve256V1Context,
            BignNamedCurve.Curve384V1 => Curve384V1Context,
            BignNamedCurve.Curve512V1 => Curve512V1Context,
            _ => null
        };

        if (entry is null)
        {
            parameters = null;
            return false;
        }

        parameters = entry.Value.Parameters;
        return true;
    }

    internal static bool TryGetContext(BignNamedCurve curve, [NotNullWhen(true)] out BignCurveContext? context)
    {
        Lazy<BignCurveContext>? entry = curve switch
        {
            BignNamedCurve.Curve256V1 => Curve256V1Context,
            BignNamedCurve.Curve384V1 => Curve384V1Context,
            BignNamedCurve.Curve512V1 => Curve512V1Context,
            _ => null
        };

        if (entry is null)
        {
            context = null;
            return false;
        }

        context = entry.Value;
        return true;
    }

    internal static bool TryGetByName(string? name, [NotNullWhen(true)] out BignCurveParameters? parameters)
    {
        if (name is null)
        {
            parameters = null;
            return false;
        }

        if (string.Equals(name, Curve256V1Name, StringComparison.OrdinalIgnoreCase))
            return TryGet(BignNamedCurve.Curve256V1, out parameters);

        if (string.Equals(name, Curve384V1Name, StringComparison.OrdinalIgnoreCase))
            return TryGet(BignNamedCurve.Curve384V1, out parameters);

        if (string.Equals(name, Curve512V1Name, StringComparison.OrdinalIgnoreCase))
            return TryGet(BignNamedCurve.Curve512V1, out parameters);

        parameters = null;
        return false;
    }

    internal static bool TryGetByOid(ReadOnlySpan<byte> derOid, [NotNullWhen(true)] out BignCurveParameters? parameters)
    {
        if (derOid.SequenceEqual(Curve256V1OidBytes))
            return TryGet(BignNamedCurve.Curve256V1, out parameters);

        if (derOid.SequenceEqual(Curve384V1OidBytes))
            return TryGet(BignNamedCurve.Curve384V1, out parameters);

        if (derOid.SequenceEqual(Curve512V1OidBytes))
            return TryGet(BignNamedCurve.Curve512V1, out parameters);

        parameters = null;
        return false;
    }

    private static BignCurveContext CreateContext(
        string name,
        int level,
        string pHex,
        string aHex,
        string bHex,
        string seedHex,
        string gyHex,
        string qHex,
        byte[] oid)
    {
        byte[] p = Convert.FromHexString(pHex.Replace(" ", string.Empty));
        byte[] a = Convert.FromHexString(aHex.Replace(" ", string.Empty));
        byte[] b = Convert.FromHexString(bHex.Replace(" ", string.Empty));
        byte[] seed = Convert.FromHexString(seedHex.Replace(" ", string.Empty));
        byte[] gy = Convert.FromHexString(gyHex.Replace(" ", string.Empty));
        byte[] q = Convert.FromHexString(qHex.Replace(" ", string.Empty));
        byte[] gx = new byte[p.Length];

        BignCurveParameters parameters = new(level, p, a, b, seed, gx, gy, q, cofactor: 1, oid: oid);

        Func<BignCurveParameters, bool> validator = SelfCheckValidator ?? BignEcParametersService.ValidateParameters;
        if (!validator(parameters))
        {
            throw new InvalidOperationException(
                $"Самопроверка bign-valec встроенных параметров кривой {name} не прошла.");
        }

        return BignCurveContext.GetOrCreate(parameters);
    }
}
