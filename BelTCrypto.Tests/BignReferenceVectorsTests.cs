using System.Diagnostics;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Эталонные векторы математического ядра bign (СТБ 34.101.45-2013, Прил. Б, Д)")]
public class BignReferenceVectorsTests
{
    // bign-curve256v1 (l = 128), Прил. Б.1
    private const string P =
        "43FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string A =
        "40FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";
    private const string B =
        "F1039CD6 6B7D2EB2 53928B97 6950F54C BEFBD8E4 AB3AC1D2 EDA8F315 156CCE77";
    private const string YG =
        "936A5104 18CF291E 52F608C4 66399178 5D83D651 A3C9E45C 9FD616FB 3CFCF76B";

    // Д.1 (bign-genkeypair): d и Q = d * G
    private const string D1 =
        "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string Q1X =
        "BD1A5650 179D79E0 3FCEE49D 4C2BD5DD F54CE46D 0CF11E4F F87BF7A8 90857FD0";
    private const string Q1Y =
        "7AC6A603 61E8C817 3491686D 461B2826 190C2EDA 5909054A 9AB84D2A B9D99A90";

    // Д.2 (bign-with-hspec): d и Q = d * G
    private const string D2 =
        "4C0E74B2 CD5811AD 21F23DE7 E0FA742C 3ED6EC48 3C461CE1 5C33A77A A308B7D2";
    private const string Q2X =
        "CCEEF1A3 13A40664 9D15DA0A 851D486A 695B641B 20611776 252FFDCE 39C71060";
    private const string Q2Y =
        "7C9EA1F3 3C23D20D FCB8485A 88BE6523 A28ECC32 15B47FA2 89D6C9BE 1CE837C0";

    // bign-curve384v1 (l = 192) и bign-curve512v1 (l = 256), Прил. Б.2, Б.3: G = (0, yG)
    private const string YG384 =
        "51C433F7 31CB5EEA F9422A6B 273E4084 55D3B166 9EE74905 A0FF86DC 119A723A " +
        "89BF2D43 7E113063 9E9E2EA8 2482435D";
    private const string YG512 =
        "BDEDEFCE 6FAE92B7 040D4CC9 B983AA67 6122E8EE 957377FF D26FFA0E E2DD7369 " +
        "DACACC00 1BF8EDD2 E2BC61B3 B341ABB0 AB8FD1A0 F7E682B1 817603E4 7AFF26A8";

    private IBignCurve _curve = null!;
    private byte[] _gY = null!;

    [SetUp]
    public void Setup()
    {
        IBignField field = BignFieldFactory.Create(BignHex.ToBytes(P));
        _curve = BignCurveFactory.Create(field, BignHex.ToBytes(A), BignHex.ToBytes(B));
        _gY = BignHex.ToBytes(YG);
    }

    [Test]
    [Description("AC-5 (Д.1): скалярное умножение эталонной ключевой пары bign-curve256v1")]
    public void MultiplyScalar_D1KeyPair_MatchesStandard()
    {
        byte[] x = new byte[32];
        byte[] y = new byte[32];

        _curve.MultiplyScalar(BignHex.ToBytes(D1), new byte[32], _gY, false, x, y, out bool infinity);

        Assert.Multiple(() =>
        {
            Assert.That(infinity, Is.False);
            Assert.That(x, Is.EqualTo(BignHex.ToBytes(Q1X)), "Q.x");
            Assert.That(y, Is.EqualTo(BignHex.ToBytes(Q1Y)), "Q.y");
        });
    }

    [Test]
    [Description("AC-5 (Д.2): скалярное умножение эталонной ключевой пары bign-curve256v1")]
    public void MultiplyScalar_D2KeyPair_MatchesStandard()
    {
        byte[] x = new byte[32];
        byte[] y = new byte[32];

        _curve.MultiplyScalar(BignHex.ToBytes(D2), new byte[32], _gY, false, x, y, out bool infinity);

        Assert.Multiple(() =>
        {
            Assert.That(infinity, Is.False);
            Assert.That(x, Is.EqualTo(BignHex.ToBytes(Q2X)), "Q.x");
            Assert.That(y, Is.EqualTo(BignHex.ToBytes(Q2Y)), "Q.y");
        });
    }

    [Test]
    [Description("AC-6: эталонные открытые ключи принадлежат кривой, искажённые — нет")]
    public void IsOnCurve_ReferencePoints()
    {
        Assert.Multiple(() =>
        {
            Assert.That(_curve.IsOnCurve(BignHex.ToBytes(Q1X), BignHex.ToBytes(Q1Y)), Is.True);
            Assert.That(_curve.IsOnCurve(BignHex.ToBytes(Q2X), BignHex.ToBytes(Q2Y)), Is.True);
        });

        // Искажение одной координаты на +1
        IBignField field = BignFieldFactory.Create(BignHex.ToBytes(P));
        byte[] tampered = BignHex.ToBytes(Q1X);
        byte[] one = new byte[32];
        one[0] = 1;
        byte[] tamperedPlus = new byte[32];
        field.Add(tampered, one, tamperedPlus);

        Assert.That(_curve.IsOnCurve(tamperedPlus, BignHex.ToBytes(Q1Y)), Is.False);
    }

    [Test]
    [Description("Точка G = (0, yG) принадлежит bign-curve384v1 (Прил. Б.2)")]
    public void GeneratorPoint_OnCurve384()
    {
        byte[] pBytes = BignHex.Repeat(0xC3, 0xFE, 48);
        byte[] aBytes = (byte[])pBytes.Clone();
        aBytes[0] -= 3;

        IBignField field = BignFieldFactory.Create(pBytes);
        IBignCurve curve = BignCurveFactory.Create(field, aBytes, BignHex.ToBytes(
            "64BF7368 23FCA7BC 7CBDCEF3 F0E2BD14 3A2E71E9 F96A21A6 96B1FB0F BB482771 " +
            "D2345D65 AB5A0733 20EF9C95 E1DF753C"));

        Assert.That(curve.IsOnCurve(new byte[48], BignHex.ToBytes(YG384)), Is.True);
    }

    [Test]
    [Description("Точка G = (0, yG) принадлежит bign-curve512v1 (Прил. Б.3)")]
    public void GeneratorPoint_OnCurve512()
    {
        byte[] pBytes = BignHex.Repeat(0xC7, 0xFD, 64);
        byte[] aBytes = (byte[])pBytes.Clone();
        aBytes[0] -= 3;

        IBignField field = BignFieldFactory.Create(pBytes);
        IBignCurve curve = BignCurveFactory.Create(field, aBytes, BignHex.ToBytes(
            "909C13D6 98693409 7AA2493A 272286EA 43A2AC87 8C003329 955E24C4 B5DC1127 " +
            "88B0ADDA E313CE17 51255DDD EEA9C65B 8958FD60 6A5D8CD8 438C3B93 4459B46C"));

        Assert.That(curve.IsOnCurve(new byte[64], BignHex.ToBytes(YG512)), Is.True);
    }

    [Test]
    [Description("Краевые случаи скалярного умножения: 1*G = G и q*G = O (q — порядок из Прил. Б.1)")]
    public void MultiplyScalar_EdgeScalars()
    {
        // q = 2^256 - 51359303463308904523350978545619999225 (Прил. Б.1)
        byte[] q =
        [
            0x07, 0x66, 0x3D, 0x26, 0x99, 0xBF, 0x5A, 0x7E,
            0xFC, 0x4D, 0xFB, 0x0D, 0xD6, 0x8E, 0x5C, 0xD9,
            .. Enumerable.Repeat((byte)0xFF, 16),
        ];
        byte[] one = new byte[32];
        one[0] = 1;
        byte[] x = new byte[32];
        byte[] y = new byte[32];

        // 1 * G = G
        _curve.MultiplyScalar(one, new byte[32], _gY, false, x, y, out bool infinity);
        Assert.Multiple(() =>
        {
            Assert.That(infinity, Is.False);
            Assert.That(x, Is.EqualTo(new byte[32]));
            Assert.That(y, Is.EqualTo(_gY));
        });

        // q * G = O
        _curve.MultiplyScalar(q, new byte[32], _gY, false, x, y, out infinity);
        Assert.That(infinity, Is.True, "q * G должна быть точкой на бесконечности");
    }

    [Test]
    [Description("AC-7: производительность скалярного умножения (порог 50 мс)")]
    public void MultiplyScalar_Performance_Under50Ms()
    {
        var random = new Random(7);
        byte[] k = new byte[32];
        byte[] x = new byte[32];
        byte[] y = new byte[32];

        long totalMs = 0;
        const int iterations = 20;
        for (int i = 0; i < iterations; i++)
        {
            random.NextBytes(k);
            k[31] &= 0x7F; // гарантированно меньше q по длине

            var stopwatch = Stopwatch.StartNew();
            _curve.MultiplyScalar(k, new byte[32], _gY, false, x, y, out _);
            stopwatch.Stop();
            totalMs += stopwatch.ElapsedMilliseconds;
        }

        double average = (double)totalMs / iterations;
        TestContext.Out.WriteLine($"Среднее время скалярного умножения: {average:F1} мс ({iterations} итераций)");

        Assert.That(average, Is.LessThan(50), "Скалярное умножение должно укладываться в 50 мс");
    }
}
