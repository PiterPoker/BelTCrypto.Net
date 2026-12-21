using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Детерминированная генерация одноразового личного ключа bign-genk (СТБ 34.101.45-2013, п. 6.3.3)")]
public class BignNonceGeneratorTests
{
    private const string BeltHashOidHex = "06092A7000020022651F51";

    private const string Genk003Message =
        "Порядок q должен удовлетворять условию 2^(2l-1) < q < 2^(2l) (n = 32, 48 или 64 байта).";
    private const string Genk002Message = "Идентификатор OID(h) не может быть пустым.";
    private const string Genk001Message = "Хэш-значение H должно быть 2l бит (n байт).";
    private const string Key001Message = "Личный ключ d должен быть числом из диапазона [1, q-1].";

    // Прил. Б.1: bign-curve256v1 (l = 128, n = 32 байта)
    private const string Q256 =
        "07663D26 99BF5A7E FC4DFB0D D68E5CD9 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF";

    // Прил. Г.1: личный ключ d
    private const string D1 =
        "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";

    // Прил. Г.6: t отсутствует (пустое слово)
    private const string G6H =
        "ABEF9725 D4C5A835 97A367D1 4494CC25 42F20F65 9DDFECC9 61A3EC55 0CBA8C75";
    private const string G6Theta =
        "D61E3A91 0550E3BC AD5BF4F5 26FB8DAA DEA9C132 E0BAEE03 169DF4DF 9BD6C20C";
    private const string G6K =
        "829614D8 411DBBC4 E1F2471A 40045864 40FD8C95 53FAB6A1 A45CE417 AE97111E";

    // Прил. Г.7 (с учётом «Поправки к официальной редакции 1»): t длиной 23 байта
    private const string G7H =
        "9D02EE44 6FB6A29F E5C982D4 B13AF9D3 E90861BC 4CEF27CF 306BFB0B 174A154A";
    private const string G7T =
        "BE329713 43FC9A48 A02A885F 194B09A1 7ECDA4D0 1544AF";
    private const string G7Theta =
        "AE443163 32A85C3B 9F6B31EE EADFF088 D30FE507 021AC86A 3EC8E087 4ED33648";
    private const string G7K =
        "7ADC8713 283EBFA5 47A2AD9C DFB245AE 0F7B968D F0F91CB7 85D1F932 A3583107";

    private IBignNonceGenerator _generator = null!;
    private BignNonceGenerator _core = null!;

    [SetUp]
    public void SetUp()
    {
        _generator = BignNonceGeneratorFactory.Create();
        _core = new BignNonceGenerator();
    }

    private static IEnumerable<TestCaseData> BuiltinCurveCases()
    {
        yield return new TestCaseData(
            BignNamedCurve.Curve256V1, 128,
            "07663D26 99BF5A7E FC4DFB0D D68E5CD9 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
        yield return new TestCaseData(
            BignNamedCurve.Curve384V1, 192,
            "B7A70CF3 3FDCB73D 0AFFA4A6 E7DA4680 BB7BAF73 03C4CC6C FEFFFFFF FFFFFFFF " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
        yield return new TestCaseData(
            BignNamedCurve.Curve512V1, 256,
            "F18E060D 49ADFFDC 32DF5695 E5CA1B36 F413212E B0EB6BF2 4E009801 2C09C0B2 " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
    }

    private static IEnumerable<TestCaseData> RoundCases()
    {
        foreach (int nW in new[] { 2, 3, 4 })
        {
            foreach (uint i in new[] { 1u, 2u, 7u, 0x12345678u, uint.MaxValue })
            {
                yield return new TestCaseData(nW, i);
            }
        }
    }

    [Test]
    [Description("AC-10 (Прил. Г.6): пустая строка t — θ = D61E3A91…9BD6C20C, k = 829614D8…AE97111E")]
    public void Generate_VectorG6_MatchesStandardThetaAndNonce()
    {
        byte[] q = BignHex.ToBytes(Q256);
        byte[] d = BignHex.ToBytes(D1);
        byte[] oid = BignHex.ToBytes(BeltHashOidHex);
        byte[] h = BignHex.ToBytes(G6H);
        byte[] expectedTheta = BignHex.ToBytes(G6Theta);
        byte[] expectedK = BignHex.ToBytes(G6K);
        byte[] theta = new byte[32];
        byte[] kExplicit = new byte[32];
        byte[] kBuiltin = new byte[32];

        Assert.That(BignNonceGenerator.BeltHashOidDer.ToArray(), Is.EqualTo(oid), "Встроенный DER OID belt-hash (BR-11)");

        BignNonceGenerator.ComputeTheta(d, oid, ReadOnlySpan<byte>.Empty, theta);
        _generator.Generate(q, d, oid, h, kExplicit);
        _generator.GenerateWithBeltHash(q, d, h, kBuiltin);

        Assert.Multiple(() =>
        {
            Assert.That(theta, Is.EqualTo(expectedTheta), "θ из таблицы Г.6");
            Assert.That(kExplicit, Is.EqualTo(expectedK), "k из таблицы Г.6");
            Assert.That(kBuiltin, Is.EqualTo(expectedK), "GenerateWithBeltHash совпадает с Generate");
            Assert.That(BignNonceGenerator.IsValidCandidate(kExplicit, q), Is.True, "k ∈ [1, q − 1]");
        });
    }

    [Test]
    [Description("AC-11 (Прил. Г.7, поправка 1): t длиной 23 байта — θ = AE443163…4ED33648, k = 7ADC8713…A3583107")]
    public void Generate_VectorG7WithErrata1_MatchesStandardThetaAndNonce()
    {
        byte[] q = BignHex.ToBytes(Q256);
        byte[] d = BignHex.ToBytes(D1);
        byte[] oid = BignHex.ToBytes(BeltHashOidHex);
        byte[] h = BignHex.ToBytes(G7H);
        byte[] t = BignHex.ToBytes(G7T);
        byte[] expectedTheta = BignHex.ToBytes(G7Theta);
        byte[] expectedK = BignHex.ToBytes(G7K);
        byte[] theta = new byte[32];
        byte[] kExplicit = new byte[32];
        byte[] kBuiltin = new byte[32];

        Assert.That(t, Has.Length.EqualTo(23));

        BignNonceGenerator.ComputeTheta(d, oid, t, theta);
        _generator.Generate(q, d, oid, h, kExplicit, t);
        _generator.GenerateWithBeltHash(q, d, h, kBuiltin, t);

        Assert.Multiple(() =>
        {
            Assert.That(theta, Is.EqualTo(expectedTheta), "θ из таблицы Г.7 (поправка 1)");
            Assert.That(kExplicit, Is.EqualTo(expectedK), "k из таблицы Г.7 (поправка 1)");
            Assert.That(kBuiltin, Is.EqualTo(expectedK), "GenerateWithBeltHash совпадает с Generate");
        });
    }

    [Test]
    [Description("AC-10 / AC-14: ComputeTheta для t длиной 469 байт (стек) и 1024 байт (ArrayPool) совпадает с прямым belt-hash(OID(h) ‖ d ‖ t)")]
    public void ComputeTheta_StackAndPooledInputs_MatchDirectHash()
    {
        byte[] oid = BignHex.ToBytes(BeltHashOidHex);
        byte[] d = BignHex.ToBytes(D1);
        IBelTHash hash = BelTHashFactory.Create();

        foreach (int tLength in new[] { 0, 512 - 11 - 32, 1024 })
        {
            byte[] t = new byte[tLength];
            RandomNumberGenerator.Fill(t);

            byte[] concatenated = Concatenate(Concatenate(oid, d), t);
            byte[] expected = new byte[32];
            byte[] actual = new byte[32];
            hash.ComputeHash(concatenated, expected);
            CryptographicOperations.ZeroMemory(concatenated);

            BignNonceGenerator.ComputeTheta(d, oid, t, actual);

            Assert.That(actual, Is.EqualTo(expected), $"t.Length = {tLength}");
            CryptographicOperations.ZeroMemory(t);
        }
    }

    [Test]
    [TestCaseSource(nameof(RoundCases))]
    [Description("AC-12 / BR-12: одиночный ExecuteRound совпадает с формулами п. 6.3.3 для n_w = 2, 3, 4 и XOR с ⟨i⟩_128 LE")]
    public void ExecuteRound_SingleRound_MatchesBr12Formulas(int nW, uint i)
    {
        int n = nW * 16;
        byte[] initial = new byte[n];
        byte[] actual = new byte[n];
        byte[] expected = new byte[n];
        byte[] theta = BelTMath.H[..32].ToArray();

        for (int j = 0; j < n; j++)
            initial[j] = (byte)(0x10 + j);

        initial.CopyTo(actual, 0);

        // Эталонный расчёт строго по формулам BR-12 на исходном состоянии r
        Span<byte> s = stackalloc byte[16];
        s.Clear();
        for (int j = 0; j < nW - 1; j++)
            BelTMath.GfBlock.Xor(s, initial.AsSpan(j * 16, 16));

        for (int j = 0; j < nW - 2; j++)
            initial.AsSpan((j + 1) * 16, 16).CopyTo(expected.AsSpan(j * 16, 16));

        Span<byte> beltOut = stackalloc byte[16];
        Span<byte> iBlock = stackalloc byte[16];
        iBlock.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(iBlock, i);
        BelTBlockFactory.Create().Encrypt(s, theta, beltOut);

        initial.AsSpan((nW - 1) * 16, 16).CopyTo(expected.AsSpan((nW - 2) * 16, 16));
        BelTMath.GfBlock.Xor(expected.AsSpan((nW - 2) * 16, 16), beltOut);
        BelTMath.GfBlock.Xor(expected.AsSpan((nW - 2) * 16, 16), iBlock);
        s.CopyTo(expected.AsSpan((nW - 1) * 16, 16));

        _core.ExecuteRound(actual, theta, i);

        Assert.That(actual, Is.EqualTo(expected), $"n_w = {nW}, i = {i}");
        CryptographicOperations.ZeroMemory(theta);
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-12: первые 2·n_w раундов ExecuteRound (i = 1…2n_w) побитово совпадают с BelTWideBlock.Encrypt(H, θ)")]
    public void ExecuteRound_FullCycleOf2NwRounds_MatchesBelTWideBlockEncrypt(BignNamedCurve curve, int level, string qHex)
    {
        int n = level / 4;
        int nW = n / 16;
        byte[] h = BignHex.ToBytes(qHex);
        byte[] theta = BelTMath.H[32..64].ToArray();
        byte[] viaRounds = h.ToArray();
        byte[] viaWideBlock = new byte[n];
        IBelTWideBlock wideBlock = BelTBlockFactory.CreateWide();

        for (uint i = 1; i <= 2 * nW; i++)
            _core.ExecuteRound(viaRounds, theta, i);

        wideBlock.Encrypt(h, theta, viaWideBlock);

        Assert.That(viaRounds, Is.EqualTo(viaWideBlock), $"l = {level}, n_w = {nW}");
        CryptographicOperations.ZeroMemory(theta);
    }

    [Test]
    [Description("AC-12 / BR-12: при малом q кандидаты r̄ = 0 и r̄ ≥ q отбраковываются только на кратных 2·n_w раундах, а счётчик i продолжается сквозным образом")]
    public void GenerateCore_SmallOrder_RejectsOnlyAtCycleBoundariesWithContinuousCounter()
    {
        // При нулевом выходе belt-block(s, θ) = 0^128 и H = (r_1 = 6, r_2 = 2) для n_w = 2:
        // i=4:  состояние [0, 0]      → r̄ = 0 отбракован;
        // i=8:  состояние [14, 2]     → r̄ = 14 ≥ q = 10 отбракован;
        // i=10: состояние [4, 11]     → r̄ = 4 < q, но 10 не кратно 4 — проверка НЕ выполняется;
        // i=12: состояние [8, 0]      → r̄ = 8 ∈ [1, 9] принят после 12 раундов.
        byte[] smallQ = new byte[32];
        smallQ[0] = 10;
        byte[] one = new byte[32];
        one[0] = 1;
        byte[] h = new byte[32];
        h[0] = 6;
        h[16] = 2;

        var scriptedBlock = new ScriptedBlock();
        var generator = new BignNonceGenerator(BelTHashFactory.Create(), scriptedBlock);
        byte[] k = new byte[32];

        generator.GenerateCore(smallQ, one, BignNonceGenerator.BeltHashOidDer, h, k, enforceOrderRange: false);

        byte[] expectedK = new byte[32];
        expectedK[0] = 8;
        byte[] expectedS = [6, 3, 4, 0, 0, 5, 6, 2, 14, 11, 4, 0];

        Assert.Multiple(() =>
        {
            Assert.That(scriptedBlock.EncryptCalls, Is.EqualTo(12), "Три полных цикла по 4 раунда, без сброса i на 1");
            Assert.That(scriptedBlock.SFirstBytes, Is.EqualTo(expectedS), "Последовательность s подтверждает сквозной счётчик i = 1…12");
            Assert.That(k, Is.EqualTo(expectedK), "Принят k = 8 на i = 12, а не r̄ = 4 на i = 10");
        });

        Assert.Multiple(() =>
        {
            Assert.That(BignNonceGenerator.IsValidCandidate(new byte[32], smallQ), Is.False, "r̄ = 0 отклоняется");
            Assert.That(BignNonceGenerator.IsValidCandidate(one, smallQ), Is.True, "r̄ = 1 принимается");
            Assert.That(BignNonceGenerator.IsValidCandidate(AddOne(smallQ, -1), smallQ), Is.True, "r̄ = q − 1 принимается");
            Assert.That(BignNonceGenerator.IsValidCandidate(smallQ, smallQ), Is.False, "r̄ = q отклоняется");
            Assert.That(BignNonceGenerator.IsValidCandidate(AddOne(smallQ, 1), smallQ), Is.False, "r̄ = q + 1 отклоняется");
            Assert.That(BignNonceGenerator.IsValidCandidate(Enumerable.Repeat((byte)0xFF, 32).ToArray(), smallQ), Is.False);
        });
    }

    [Test]
    [TestCase(2, new byte[] { 1, 0 }, 9)]
    [TestCase(3, new byte[] { 11, 0, 9 }, 8)]
    [TestCase(4, new byte[] { 27, 0, 2, 4 }, 13)]
    [Description("AC-12: GenerateCore с уменьшенным q = 2^32 (без проверки верхнего бита) для n_w = 2, 3, 4 отбраковывает кандидат на i = 2·n_w и принимает k на i = 4·n_w")]
    public void GenerateCore_ReducedOrder_RejectsFirstCandidateAndContinuesAtCycleMultiple(int nW, byte[] hBlocks, byte expectedKByte)
    {
        int n = nW * 16;
        byte[] smallQ = new byte[n];
        smallQ[4] = 1; // q = 2^32: старший бит 2l-битного слова сброшен, кандидат валиден только если старшие блоки нулевые
        byte[] d = new byte[n];
        d[0] = 1;
        byte[] h = new byte[n];
        for (int j = 0; j < nW; j++)
            h[j * 16] = hBlocks[j];

        byte[] expectedK = new byte[n];
        expectedK[0] = expectedKByte;

        var scriptedBlock = new ScriptedBlock();
        var generator = new BignNonceGenerator(BelTHashFactory.Create(), scriptedBlock);
        byte[] actualK = new byte[n];

        generator.GenerateCore(smallQ, d, BignNonceGenerator.BeltHashOidDer, h, actualK, enforceOrderRange: false);

        Assert.Multiple(() =>
        {
            Assert.That(scriptedBlock.EncryptCalls, Is.EqualTo(4 * nW), "Первый цикл (2·n_w раундов) отбракован, второй принят без сброса i");
            Assert.That(actualK, Is.EqualTo(expectedK), "k ∈ [1, q − 1] после продолжения цикла");
        });
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-13: граничные значения H = 0, q − 1, q, 2^(2l) − 1 дают k ∈ [1, q − 1] и побитово детерминированы для l = 128, 192, 256")]
    public void Generate_BoundaryHashValues_AllLevels_InRangeAndDeterministic(BignNamedCurve curve, int level, string qHex)
    {
        int n = level / 4;
        byte[] q = BignHex.ToBytes(qHex);
        byte[] one = new byte[n];
        one[0] = 1;
        byte[] qMinusOne = AddOne(q, -1);
        byte[] maxValue = Enumerable.Repeat((byte)0xFF, n).ToArray();
        byte[] k1 = new byte[n];
        byte[] k2 = new byte[n];

        Assert.That(BignCurveParametersFactory.Get(curve).Q.ToArray(), Is.EqualTo(q), "Контроль константы q из Прил. Б");

        foreach ((string name, byte[] h) in new[]
        {
            ("H = 0", new byte[n]),
            ("H = q − 1", qMinusOne),
            ("H = q", q),
            ("H = 2^(2l) − 1", maxValue)
        })
        {
            foreach ((string dName, byte[] d) in new[] { ("d = 1", one), ("d = q − 1", qMinusOne) })
            {
                _generator.GenerateWithBeltHash(q, d, h, k1, BignHex.ToBytes(G7T));
                _generator.GenerateWithBeltHash(q, d, h, k2, BignHex.ToBytes(G7T));

                Assert.Multiple(() =>
                {
                    Assert.That(BignNonceGenerator.IsValidCandidate(k1, q), Is.True, $"{name}, {dName}: k ∈ [1, q − 1]");
                    Assert.That(k2, Is.EqualTo(k1), $"{name}, {dName}: повторный вызов даёт тот же k (BR-13)");
                });
            }
        }
    }

    [Test]
    [Description("AC-13 / BR-13: изменение t, H, d или OID(h) изменяет одноразовый ключ k")]
    public void Generate_ChangedInputs_ChangeNonce()
    {
        byte[] q = BignHex.ToBytes(Q256);
        byte[] d = BignHex.ToBytes(D1);
        byte[] oid = BignHex.ToBytes(BeltHashOidHex);
        byte[] h = BignHex.ToBytes(G6H);
        byte[] kBase = new byte[32];
        byte[] kChanged = new byte[32];

        _generator.Generate(q, d, oid, h, kBase);

        byte[] d2 = (byte[])d.Clone();
        d2[0] ^= 1;
        byte[] h2 = (byte[])h.Clone();
        h2[0] ^= 1;
        byte[] oid2 = [0x06, 0x01, 0x2A];

        _generator.Generate(q, d2, oid, h, kChanged);
        Assert.That(kChanged, Is.Not.EqualTo(kBase), "Изменение d изменяет k");

        _generator.Generate(q, d, oid, h2, kChanged);
        Assert.That(kChanged, Is.Not.EqualTo(kBase), "Изменение H изменяет k");

        _generator.Generate(q, d, oid, h, kChanged, BignHex.ToBytes(G7T));
        Assert.That(kChanged, Is.Not.EqualTo(kBase), "Изменение t изменяет k");

        _generator.Generate(q, d, oid2, h, kChanged);
        Assert.That(kChanged, Is.Not.EqualTo(kBase), "Изменение OID(h) изменяет k");
    }

    [Test]
    [Description("AC-13 / GENK-003: неверная длина q (0, 16, 31, 33, 65) или сброшенный старший бит q вызывают ArgumentException")]
    public void Generate_InvalidOrderLengthOrTopBit_ThrowsGenk003()
    {
        foreach (int badLength in new[] { 0, 16, 31, 33, 65 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _generator.Generate(new byte[badLength], new byte[badLength], BignNonceGenerator.BeltHashOidDer, new byte[badLength], new byte[badLength]))!;
            Assert.That(ex.Message, Does.StartWith(Genk003Message), $"q.Length = {badLength}");
        }

        foreach (int n in new[] { 32, 48, 64 })
        {
            byte[] qWithoutTopBit = Enumerable.Repeat((byte)0xFF, n).ToArray();
            qWithoutTopBit[n - 1] = 0x7F;
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(qWithoutTopBit, new byte[n], new byte[n], new byte[n]))!;
            Assert.That(ex.Message, Does.StartWith(Genk003Message), $"n = {n}, старший бит сброшен");

            ArgumentException exZero = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(new byte[n], new byte[n], new byte[n], new byte[n]))!;
            Assert.That(exZero.Message, Does.StartWith(Genk003Message));
        }
    }

    [Test]
    [Description("AC-13 / KEY-001 / ARG-001 / GENK-001 / GENK-002: валидация d, длин H, k и пустого OID(h)")]
    public void Generate_InvalidKeyHashLengthOrOid_ThrowsContractErrors()
    {
        byte[] q = BignHex.ToBytes(Q256);
        byte[] d = BignHex.ToBytes(D1);
        byte[] oid = BignHex.ToBytes(BeltHashOidHex);
        byte[] h = BignHex.ToBytes(G6H);
        byte[] k = new byte[32];

        foreach ((string name, byte[] badD) in new[]
        {
            ("d = 0", new byte[32]),
            ("d = q", q),
            ("d = q + 1", AddOne(q, 1)),
            ("d = 2^256 − 1", Enumerable.Repeat((byte)0xFF, 32).ToArray())
        })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(q, badD, h, k))!;
            Assert.That(ex.Message, Does.StartWith(Key001Message), name);
        }

        foreach (int badLength in new[] { 0, 31, 33 })
        {
            ArgumentException exD = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(q, new byte[badLength], h, k))!;
            Assert.That(exD.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."), $"d.Length = {badLength}");

            ArgumentException exH = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(q, d, new byte[badLength], k))!;
            Assert.That(exH.Message, Does.StartWith(Genk001Message), $"hashValue.Length = {badLength}");

            ArgumentException exK = Assert.Throws<ArgumentException>(() =>
                _generator.GenerateWithBeltHash(q, d, h, new byte[badLength]))!;
            Assert.That(exK.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."), $"k.Length = {badLength}");
        }

        ArgumentException exOid = Assert.Throws<ArgumentException>(() =>
            _generator.Generate(q, d, ReadOnlySpan<byte>.Empty, h, k))!;
        Assert.That(exOid.Message, Does.StartWith(Genk002Message));
    }

    [Test]
    [Description("AC-14: производительность bign-genk на bign-curve256v1 укладывается в 50 мс")]
    public void GenerateWithBeltHash_Curve256V1_AverageUnder50Ms()
    {
        byte[] q = BignHex.ToBytes(Q256);
        byte[] d = BignHex.ToBytes(D1);
        byte[] h = BignHex.ToBytes(G6H);
        byte[] t = BignHex.ToBytes(G7T);
        byte[] k = new byte[32];

        // Прогрев JIT перед замером
        _generator.GenerateWithBeltHash(q, d, h, k, t);

        const int iterations = 50;
        long totalMs = 0;
        for (int i = 0; i < iterations; i++)
        {
            var stopwatch = Stopwatch.StartNew();
            _generator.GenerateWithBeltHash(q, d, h, k, t);
            stopwatch.Stop();
            totalMs += stopwatch.ElapsedMilliseconds;
        }

        double average = (double)totalMs / iterations;
        TestContext.Out.WriteLine($"Среднее время bign-genk (curve256v1): {average:F3} мс ({iterations} итераций)");
        Assert.That(average, Is.LessThan(50), "bign-genk на curve256v1 должен укладываться в 50 мс");
    }

    private static byte[] Concatenate(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        byte[] result = new byte[x.Length + y.Length];
        x.CopyTo(result);
        y.CopyTo(result.AsSpan(x.Length));
        return result;
    }

    private static byte[] AddOne(ReadOnlySpan<byte> value, int delta)
    {
        byte[] result = value.ToArray();
        int carry = delta;
        for (int i = 0; i < result.Length && carry != 0; i++)
        {
            int sum = result[i] + carry;
            result[i] = (byte)sum;
            carry = sum >> 8;
        }

        return result;
    }

    /// <summary>
    /// Тестовый примитив belt-block: возвращает 0^128 и запоминает первые байты входов s
    /// для проверки сквозной нумерации раундов i в bign-genk.
    /// </summary>
    private sealed class ScriptedBlock : IBelTBlock
    {
        private readonly List<byte> _sFirstBytes = [];

        public int EncryptCalls => _sFirstBytes.Count;
        public List<byte> SFirstBytes => _sFirstBytes;

        public void Encrypt(ReadOnlySpan<byte> x, ReadOnlySpan<byte> k, Span<byte> y)
        {
            Assert.That(x.Length, Is.EqualTo(16));
            Assert.That(k.Length, Is.EqualTo(32));
            if (_sFirstBytes.Count >= 100)
                throw new InvalidOperationException("Превышен предел 100 раундов в тесте (защита от зацикливания).");

            _sFirstBytes.Add(x[0]);
            y.Clear();
        }

        public void Decrypt(ReadOnlySpan<byte> y, ReadOnlySpan<byte> k, Span<byte> x)
            => throw new NotSupportedException();
    }
}
