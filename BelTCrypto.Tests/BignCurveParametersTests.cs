using BelTCrypto.Core;
using BelTCrypto.Core.Factories;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Встроенные параметры кривых bign, поиск в реестре и модели данных (СТБ 34.101.45-2013, Прил. Б)")]
public class BignCurveParametersTests
{
    // bign-curve256v1 (l = 128, n = 32 байта), Прил. Б.1
    private const string P256 =
        "43FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string A256 =
        "40FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string B256 =
        "F1039CD6 6B7D2EB2 53928B97 6950F54C BEFBD8E4 AB3AC1D2 EDA8F315 156CCE77";
    private const string Seed256 = "5E380100 00000000";
    private const string Q256 =
        "07663D26 99BF5A7E FC4DFB0D D68E5CD9 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string YG256 =
        "936A5104 18CF291E 52F608C4 66399178 5D83D651 A3C9E45C 9FD616FB 3CFCF76B";
    private const string Oid256 = "060A2A7000020022652D0301";

    // bign-curve384v1 (l = 192, n = 48 байт), Прил. Б.2
    private const string P384 =
        "C3FEFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string A384 =
        "C0FEFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string B384 =
        "64BF7368 23FCA7BC 7CBDCEF3 F0E2BD14 3A2E71E9 F96A21A6 96B1FB0F BB482771 " +
        "D2345D65 AB5A0733 20EF9C95 E1DF753C";
    private const string Seed384 = "23AF0000 00000000";
    private const string Q384 =
        "B7A70CF3 3FDCB73D 0AFFA4A6 E7DA4680 BB7BAF73 03C4CC6C FEFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string YG384 =
        "51C433F7 31CB5EEA F9422A6B 273E4084 55D3B166 9EE74905 A0FF86DC 119A723A " +
        "89BF2D43 7E113063 9E9E2EA8 2482435D";
    private const string Oid384 = "060A2A7000020022652D0302";

    // bign-curve512v1 (l = 256, n = 64 байта), Прил. Б.3
    private const string P512 =
        "C7FDFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string A512 =
        "C4FDFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string B512 =
        "909C13D6 98693409 7AA2493A 272286EA 43A2AC87 8C003329 955E24C4 B5DC1127 " +
        "88B0ADDA E313CE17 51255DDD EEA9C65B 8958FD60 6A5D8CD8 438C3B93 4459B46C";
    private const string Seed512 = "AE170200 00000000";
    private const string Q512 =
        "F18E060D 49ADFFDC 32DF5695 E5CA1B36 F413212E B0EB6BF2 4E009801 2C09C0B2 " +
        "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string YG512 =
        "BDEDEFCE 6FAE92B7 040D4CC9 B983AA67 6122E8EE 957377FF D26FFA0E E2DD7369 " +
        "DACACC00 1BF8EDD2 E2BC61B3 B341ABB0 AB8FD1A0 F7E682B1 817603E4 7AFF26A8";
    private const string Oid512 = "060A2A7000020022652D0303";

    private static IEnumerable<TestCaseData> BuiltinCurveCases()
    {
        yield return new TestCaseData(
            BignNamedCurve.Curve256V1, "bign-curve256v1", 128,
            P256, A256, B256, Seed256, Q256, YG256, Oid256);
        yield return new TestCaseData(
            BignNamedCurve.Curve384V1, "bign-curve384v1", 192,
            P384, A384, B384, Seed384, Q384, YG384, Oid384);
        yield return new TestCaseData(
            BignNamedCurve.Curve512V1, "bign-curve512v1", 256,
            P512, A512, B512, Seed512, Q512, YG512, Oid512);
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-1: побитовое совпадение LE-констант p, a, b, seed, G=(0, yG), q, h=1 и DER OID с Прил. Б.1–Б.3")]
    public void Get_BuiltinCurves_MatchStandardConstants(
        BignNamedCurve curve,
        string name,
        int level,
        string pHex,
        string aHex,
        string bHex,
        string seedHex,
        string qHex,
        string gyHex,
        string oidHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);

        Assert.Multiple(() =>
        {
            Assert.That(parameters.Level, Is.EqualTo(level));
            Assert.That(parameters.OperandBytes, Is.EqualTo(level / 4));
            Assert.That(parameters.P.ToArray(), Is.EqualTo(BignHex.ToBytes(pHex)), "p");
            Assert.That(parameters.A.ToArray(), Is.EqualTo(BignHex.ToBytes(aHex)), "a");
            Assert.That(parameters.B.ToArray(), Is.EqualTo(BignHex.ToBytes(bHex)), "b");
            Assert.That(parameters.Seed.ToArray(), Is.EqualTo(BignHex.ToBytes(seedHex)), "seed");
            Assert.That(parameters.Gx.ToArray(), Is.EqualTo(new byte[level / 4]), "x_G = 0");
            Assert.That(parameters.Gy.ToArray(), Is.EqualTo(BignHex.ToBytes(gyHex)), "y_G");
            Assert.That(parameters.Q.ToArray(), Is.EqualTo(BignHex.ToBytes(qHex)), "q");
            Assert.That(parameters.Cofactor, Is.EqualTo((byte)1), "h = 1");
            Assert.That(parameters.Oid.ToArray(), Is.EqualTo(BignHex.ToBytes(oidHex)), "DER OID");
        });

        // Построение контекста подтверждает простоту p ≡ 3 (mod 4) и несингулярность кривой
        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        Assert.That(context.Parameters, Is.SameAs(parameters));
        Assert.That(context.Field.ModulusLengthBits, Is.EqualTo(2 * level));
        Assert.That(context.Curve.IsOnCurve(parameters.Gx, parameters.Gy), Is.True);

        // Проверка q·G = O (часть AC-1; полная самопроверка bign-valec выполняется в Workstream B)
        int n = level / 4;
        context.Curve.MultiplyScalar(parameters.Q, parameters.Gx, parameters.Gy, false,
            new byte[n], new byte[n], out bool infinity);
        Assert.That(infinity, Is.True, "q * G должна быть точкой на бесконечности");
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-1: поиск по enum, имени (без учёта регистра) и DER OID возвращает один и тот же экземпляр")]
    public void Lookup_ByEnumNameAndOid_ReturnsSameInstance(
        BignNamedCurve curve,
        string name,
        int level,
        string pHex,
        string aHex,
        string bHex,
        string seedHex,
        string qHex,
        string gyHex,
        string oidHex)
    {
        BignCurveParameters expected = BignCurveParametersFactory.Get(curve);
        BignCurveParameters byOid = BignCurveParametersFactory.GetByOid(BignHex.ToBytes(oidHex));

        Assert.Multiple(() =>
        {
            Assert.That(BignCurveParametersFactory.GetByName(name), Is.SameAs(expected));
            Assert.That(BignCurveParametersFactory.GetByName(name.ToUpperInvariant()), Is.SameAs(expected));
            Assert.That(BignCurveParametersFactory.GetByName(name.ToLowerInvariant()), Is.SameAs(expected));
            Assert.That(byOid, Is.SameAs(expected));
        });
    }

    [Test]
    [Description("AC-1: TryGetByName и TryGetByOid возвращают true для известных и false для неизвестных идентификаторов")]
    public void TryGet_KnownAndUnknown_ReturnsExpectedResult()
    {
        Assert.Multiple(() =>
        {
            Assert.That(BignCurveParametersFactory.TryGetByName("BIGN-Curve256v1", out BignCurveParameters? byName), Is.True);
            Assert.That(byName, Is.SameAs(BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1)));

            Assert.That(BignCurveParametersFactory.TryGetByOid(BignHex.ToBytes(Oid512), out BignCurveParameters? byOid), Is.True);
            Assert.That(byOid, Is.SameAs(BignCurveParametersFactory.Get(BignNamedCurve.Curve512V1)));

            Assert.That(BignCurveParametersFactory.TryGetByName("bign-curve128v1", out BignCurveParameters? unknownName), Is.False);
            Assert.That(unknownName, Is.Null);

            Assert.That(BignCurveParametersFactory.TryGetByName("", out BignCurveParameters? emptyName), Is.False);
            Assert.That(emptyName, Is.Null);

            Assert.That(BignCurveParametersFactory.TryGetByName(null!, out BignCurveParameters? nullName), Is.False);
            Assert.That(nullName, Is.Null);

            Assert.That(BignCurveParametersFactory.TryGetByOid(ReadOnlySpan<byte>.Empty, out BignCurveParameters? emptyOid), Is.False);
            Assert.That(emptyOid, Is.Null);

            Assert.That(BignCurveParametersFactory.TryGetByOid(new byte[12], out BignCurveParameters? zeroOid), Is.False);
            Assert.That(zeroOid, Is.Null);

            Assert.That(BignCurveParametersFactory.TryGetByOid(new byte[11], out BignCurveParameters? shortOid), Is.False);
            Assert.That(shortOid, Is.Null);
        });
    }

    [Test]
    [Description("AC-1: защитное копирование — изменение исходных массивов после создания не меняет параметры модели")]
    public void Constructor_DefensiveCopy_IgnoresInputArrayMutation()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] b = BignHex.ToBytes(B256);
        byte[] seed = BignHex.ToBytes(Seed256);
        byte[] gx = new byte[32];
        byte[] gy = BignHex.ToBytes(YG256);
        byte[] q = BignHex.ToBytes(Q256);
        byte[] oid = BignHex.ToBytes(Oid256);

        BignCurveParameters parameters = new(128, p, a, b, seed, gx, gy, q, 1, oid);

        Array.Fill(p, (byte)0x00);
        Array.Fill(a, (byte)0x00);
        Array.Fill(b, (byte)0x00);
        Array.Fill(seed, (byte)0xFF);
        Array.Fill(gx, (byte)0x01);
        Array.Fill(gy, (byte)0x00);
        Array.Fill(q, (byte)0x00);
        Array.Fill(oid, (byte)0x00);

        Assert.Multiple(() =>
        {
            Assert.That(parameters.P.ToArray(), Is.EqualTo(BignHex.ToBytes(P256)));
            Assert.That(parameters.A.ToArray(), Is.EqualTo(BignHex.ToBytes(A256)));
            Assert.That(parameters.B.ToArray(), Is.EqualTo(BignHex.ToBytes(B256)));
            Assert.That(parameters.Seed.ToArray(), Is.EqualTo(BignHex.ToBytes(Seed256)));
            Assert.That(parameters.Gx.ToArray(), Is.EqualTo(new byte[32]));
            Assert.That(parameters.Gy.ToArray(), Is.EqualTo(BignHex.ToBytes(YG256)));
            Assert.That(parameters.Q.ToArray(), Is.EqualTo(BignHex.ToBytes(Q256)));
            Assert.That(parameters.Oid.ToArray(), Is.EqualTo(BignHex.ToBytes(Oid256)));
        });
    }

    [Test]
    [Description("CURVE-001: BignCurveParametersFactory.Get при неизвестном значении BignNamedCurve выбрасывает ArgumentException")]
    public void Get_UnknownNamedCurve_ThrowsCurve001()
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() => BignCurveParametersFactory.Get((BignNamedCurve)0))!;
        Assert.That(ex.Message, Does.StartWith("Неизвестная именованная кривая bign."));

        ex = Assert.Throws<ArgumentException>(() => BignCurveParametersFactory.Get((BignNamedCurve)4))!;
        Assert.That(ex.Message, Does.StartWith("Неизвестная именованная кривая bign."));
    }

    [Test]
    [Description("CURVE-002: GetByName и GetByOid при неизвестной кривой выбрасывают ArgumentException")]
    public void GetByNameOrOid_Unknown_ThrowsCurve002()
    {
        ArgumentException byName = Assert.Throws<ArgumentException>(() => BignCurveParametersFactory.GetByName("unknown-curve"))!;
        Assert.That(byName.Message, Does.StartWith("Неизвестное имя или идентификатор OID кривой bign."));

        ArgumentException byOid = Assert.Throws<ArgumentException>(() => BignCurveParametersFactory.GetByOid(new byte[12]))!;
        Assert.That(byOid.Message, Does.StartWith("Неизвестное имя или идентификатор OID кривой bign."));

        Assert.That(() => BignCurveParametersFactory.GetByName(null!), Throws.ArgumentNullException);
    }

    [Test]
    [Description("EC-004: длина seed, отличная от 8 байт, отклоняется конструктором BignCurveParameters")]
    public void Constructor_InvalidSeedLength_ThrowsEc004()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] b = BignHex.ToBytes(B256);
        byte[] gx = new byte[32];
        byte[] gy = BignHex.ToBytes(YG256);
        byte[] q = BignHex.ToBytes(Q256);

        foreach (int length in new[] { 0, 4, 7, 9 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                new BignCurveParameters(128, p, a, b, new byte[length], gx, gy, q))!;
            Assert.That(ex.Message, Does.StartWith("Параметр seed должен быть 8 байт (64 бит)."));
        }
    }

    [Test]
    [Description("EC-001: уровень стойкости вне {128, 192, 256} отклоняется конструктором BignCurveParameters")]
    public void Constructor_InvalidLevel_ThrowsEc001()
    {
        byte[] seed = BignHex.ToBytes(Seed256);

        foreach (int level in new[] { 0, 64, 160, 320 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                new BignCurveParameters(level, new byte[32], new byte[32], new byte[32], seed, new byte[32], new byte[32], new byte[32]))!;
            Assert.That(ex.Message, Does.StartWith("Уровень стойкости l должен быть равен 128, 192 или 256."));
        }
    }

    [Test]
    [Description("ARG-001: несовпадение длины операнда с n байтами отклоняется конструктором BignCurveParameters")]
    public void Constructor_InvalidOperandLength_ThrowsArg001()
    {
        byte[] seed = BignHex.ToBytes(Seed256);

        ArgumentException ex = Assert.Throws<ArgumentException>(() =>
            new BignCurveParameters(128, new byte[31], new byte[32], new byte[32], seed, new byte[32], new byte[32], new byte[32]))!;
        Assert.That(ex.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."));

        ex = Assert.Throws<ArgumentException>(() =>
            new BignCurveParameters(192, new byte[48], new byte[48], new byte[48], seed, new byte[47], new byte[48], new byte[48]))!;
        Assert.That(ex.Message, Does.StartWith("Операнд должен быть 48 байт (2l бит)."));
    }

    [Test]
    [Description("BignCurveParameters: проверка только длин — математически неверные значения допускаются для bign-valec")]
    public void Constructor_MathematicallyInvalidValues_AllowsConstruction()
    {
        byte[] compositeP = new byte[32];
        compositeP[31] = 0x80; // старший бит установлен, но число чётное (не простое)
        byte[] zeros = new byte[32];
        byte[] seed = new byte[8];

        BignCurveParameters parameters = new(128, compositeP, zeros, zeros, seed, zeros, zeros, zeros);
        Assert.That(parameters.P.ToArray(), Is.EqualTo(compositeP));

        // Контекст обнаруживает математическую ошибку через ArgumentException (Workstream B превратит её в false)
        Assert.That(() => BignCurveContext.TryGet(parameters, out _), Throws.ArgumentException);

        Assert.That(() => new BignCurveParameters(128, zeros, zeros, zeros, seed, zeros, zeros, zeros, cofactor: 0),
            Throws.TypeOf<ArgumentOutOfRangeException>());
        Assert.That(() => new BignCurveParameters(128, zeros, zeros, zeros, seed, zeros, zeros, zeros, oid: new byte[5]),
            Throws.ArgumentException);
    }

    [Test]
    [Description("BignValidation: HasTopBit, CompareLittleEndian, IsZero и AddOneLe64 (переполнение FF…FF → 00…00)")]
    public void BignValidation_LittleEndianHelpers()
    {
        Assert.Multiple(() =>
        {
            Assert.That(BignValidation.HasTopBit([0x00, 0x80]), Is.True);
            Assert.That(BignValidation.HasTopBit([0xFF, 0x7F]), Is.False);
            Assert.That(BignValidation.HasTopBit(ReadOnlySpan<byte>.Empty), Is.False);

            Assert.That(BignValidation.CompareLittleEndian([0x01, 0x00], [0x00, 0x01]), Is.LessThan(0));
            Assert.That(BignValidation.CompareLittleEndian([0xFF, 0xFF], [0x00, 0x00]), Is.GreaterThan(0));
            Assert.That(BignValidation.CompareLittleEndian([0x01, 0x00], [0x01, 0x00, 0x00]), Is.EqualTo(0));

            Assert.That(BignValidation.IsZero([0x00, 0x00, 0x00]), Is.True);
            Assert.That(BignValidation.IsZero([0x00, 0x01, 0x00]), Is.False);

            Span<byte> seed = stackalloc byte[8];
            seed.Fill(0xFF);
            BignValidation.AddOneLe64(seed);
            Assert.That(BignValidation.IsZero(seed), Is.True, "FF…FF + 1 mod 2^64 = 00…00");

            seed[0] = 0xFE;
            BignValidation.AddOneLe64(seed);
            Assert.That(seed[0], Is.EqualTo((byte)0xFF));
            Assert.That(BignValidation.IsZero(seed[1..]), Is.True);
        });
    }

    [Test]
    [Description("BignKeyPair: проекции Qx/Qy, идемпотентный Dispose и ObjectDisposedException после освобождения")]
    public void BignKeyPair_Dispose_WipesPrivateKeyAndBlocksAccess()
    {
        byte[] d = BignHex.ToBytes("1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269");
        byte[] publicKey = new byte[64];
        publicKey[0] = 0x11;
        publicKey[32] = 0x22;

        BignKeyPair pair = new(d, publicKey);
        Assert.Multiple(() =>
        {
            Assert.That(pair.PrivateKey.ToArray(), Is.EqualTo(d));
            Assert.That(pair.PublicKey.ToArray(), Is.EqualTo(publicKey));
            Assert.That(pair.Qx.ToArray(), Is.EqualTo(publicKey.AsSpan(0, 32).ToArray()));
            Assert.That(pair.Qy.ToArray(), Is.EqualTo(publicKey.AsSpan(32, 32).ToArray()));
        });

        pair.Dispose();
        pair.Dispose();

        Assert.Multiple(() =>
        {
            Assert.That(() => _ = pair.PrivateKey.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.PublicKey.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.Qx.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.Qy.Length, Throws.TypeOf<ObjectDisposedException>());
        });
    }
}
