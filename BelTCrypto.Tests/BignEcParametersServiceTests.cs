using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Генерация bign-genec (п. 6.1.3) и проверка bign-valec (п. 6.1.4) параметров кривых bign")]
public class BignEcParametersServiceTests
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

    private static readonly Lazy<(byte[] P, byte[] A, byte[] Q, int Exponent)> MovPair = new(BuildMovVulnerablePair);

    private IBignEcParametersService _service = null!;

    [SetUp]
    public void SetUp() => _service = BignEcParametersServiceFactory.Create();

    private static IEnumerable<TestCaseData> BuiltinCurveCases()
    {
        yield return new TestCaseData(BignNamedCurve.Curve256V1, 128, P256, A256, B256, Seed256, Q256, YG256);
        yield return new TestCaseData(BignNamedCurve.Curve384V1, 192, P384, A384, B384, Seed384, Q384, YG384);
        yield return new TestCaseData(BignNamedCurve.Curve512V1, 256, P512, A512, B512, Seed512, Q512, YG512);
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-1: bign-valec возвращает «ДА» для всех встроенных кривых Прил. Б.1–Б.3, включая проверку q·G = O")]
    public void Validate_BuiltinCurves_ReturnsTrue(
        BignNamedCurve curve,
        int level,
        string pHex,
        string aHex,
        string bHex,
        string seedHex,
        string qHex,
        string gyHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);

        Assert.Multiple(() =>
        {
            Assert.That(_service.Validate(parameters), Is.True, "Validate через интерфейс");
            Assert.That(BignEcParametersService.ValidateParameters(parameters), Is.True, "статическая самопроверка реестра");
            Assert.That(BignCurveRegistry.SelfCheckValidator, Is.Not.Null, "самопроверка реестра подключена");
            Assert.That(BignCurveRegistry.SelfCheckValidator!(parameters), Is.True, "SelfCheckValidator возвращает «ДА»");
        });
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-2: bign-genec с knownOrder воспроизводит b, seed, Gx = 0 и Gy из Прил. Б.1–Б.3; результат проходит bign-valec")]
    public void Generate_WithKnownOrder_ReproducesBuiltinCurve(
        BignNamedCurve curve,
        int level,
        string pHex,
        string aHex,
        string bHex,
        string seedHex,
        string qHex,
        string gyHex)
    {
        byte[] p = BignHex.ToBytes(pHex);
        byte[] a = BignHex.ToBytes(aHex);
        byte[] b = BignHex.ToBytes(bHex);
        byte[] seed = BignHex.ToBytes(seedHex);
        byte[] q = BignHex.ToBytes(qHex);
        byte[] gy = BignHex.ToBytes(gyHex);
        bool rejected = false;

        BignCurveParameters generated = _service.Generate(
            level, p, a, seed, q,
            onSeedRejected: (_, _) => rejected = true);

        Assert.Multiple(() =>
        {
            Assert.That(rejected, Is.False, "эталонный seed не должен отбраковываться");
            Assert.That(generated.Level, Is.EqualTo(level));
            Assert.That(generated.OperandBytes, Is.EqualTo(level / 4));
            Assert.That(generated.P.ToArray(), Is.EqualTo(p), "p");
            Assert.That(generated.A.ToArray(), Is.EqualTo(a), "a");
            Assert.That(generated.B.ToArray(), Is.EqualTo(b), "b = B̄ mod p");
            Assert.That(generated.Seed.ToArray(), Is.EqualTo(seed), "seed");
            Assert.That(generated.Gx.ToArray(), Is.EqualTo(new byte[level / 4]), "x_G = 0");
            Assert.That(generated.Gy.ToArray(), Is.EqualTo(gy), "y_G = b^((p+1)/4) mod p");
            Assert.That(generated.Q.ToArray(), Is.EqualTo(q), "q");
            Assert.That(generated.Cofactor, Is.EqualTo((byte)1), "h = 1");
            Assert.That(generated.Oid.ToArray(), Is.Empty, "Oid пользовательских параметров пуст");
            Assert.That(_service.Validate(generated), Is.True, "сгенерированные параметры проходят bign-valec");
        });
    }

    [Test]
    [Description("AC-2: перегрузка bign-genec с BignPointCountHandler передаёт (p, a, b) и возвращает параметры, проходящие bign-valec")]
    public void Generate_WithPointCounter_ReproducesBuiltinCurve()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] b = BignHex.ToBytes(B256);
        byte[] seed = BignHex.ToBytes(Seed256);
        byte[] q = BignHex.ToBytes(Q256);
        byte[] gy = BignHex.ToBytes(YG256);
        int counterCalls = 0;

        BignPointCountHandler pointCounter = (pIn, aIn, bIn, qOut, ct) =>
        {
            counterCalls++;
            Assert.That(pIn.ToArray(), Is.EqualTo(p));
            Assert.That(aIn.ToArray(), Is.EqualTo(a));
            Assert.That(bIn.ToArray(), Is.EqualTo(b));
            q.CopyTo(qOut);
            return true;
        };

        BignCurveParameters generated = _service.Generate(128, p, a, seed, pointCounter);

        Assert.Multiple(() =>
        {
            Assert.That(counterCalls, Is.EqualTo(1));
            Assert.That(generated.B.ToArray(), Is.EqualTo(b));
            Assert.That(generated.Gy.ToArray(), Is.EqualTo(gy));
            Assert.That(_service.Validate(generated), Is.True);
        });
    }

    [Test]
    [Description("AC-3 / EC-001: уровень стойкости l вне {128, 192, 256} отклоняется до первого вызова pointCounter")]
    public void Generate_InvalidLevel_ThrowsEc001BeforePointCounter()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);
        bool counterCalled = false;

        BignPointCountHandler pointCounter = (_, _, _, _, _) =>
        {
            counterCalled = true;
            return false;
        };

        foreach (int level in new[] { 0, 64, 160, 320 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.Generate(level, p, a, seed, pointCounter))!;
            Assert.That(ex.Message, Does.StartWith("Уровень стойкости l должен быть равен 128, 192 или 256."));
        }

        Assert.That(counterCalled, Is.False);
    }

    [Test]
    [Description("AC-3 / EC-002: составной p, p ≢ 3 (mod 4), p ≤ 2^(2l-1) и неверная длина p отклоняются до вызова pointCounter")]
    public void Generate_InvalidModulusP_ThrowsEc002BeforePointCounter()
    {
        byte[] validP = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);

        byte[] compositeEven = (byte[])validP.Clone();
        compositeEven[0] &= 0xFE; // 2^256 - 190 — чётное число со старшим битом 1

        byte[] compositeMax = Enumerable.Repeat((byte)0xFF, 32).ToArray(); // 2^256 - 1, составное, ≡ 3 (mod 4)

        byte[] pPlus2 = ToBytes32(BignMath.FromLittleEndian(validP) + 2); // 2^256 - 187 ≡ 1 (mod 4)

        byte[] lowTopBit = (byte[])validP.Clone();
        lowTopBit[31] &= 0x7F; // p ≤ 2^(2l-1)

        bool counterCalled = false;
        BignPointCountHandler pointCounter = (_, _, _, _, _) =>
        {
            counterCalled = true;
            return false;
        };

        foreach (byte[] invalidP in new[] { compositeEven, compositeMax, pPlus2, lowTopBit, new byte[31], new byte[33] })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.Generate(128, invalidP, a, seed, pointCounter))!;
            Assert.That(ex.Message, Does.StartWith(
                "Модуль p должен быть простым числом длиной 2l бит, большим 2^(2l-1) и сравнимым с 3 по модулю 4."));
        }

        Assert.That(counterCalled, Is.False);
    }

    [Test]
    [Description("AC-3 / EC-003, ARG-001: коэффициент a = 0, a ≥ p или неверной длины отклоняется до вызова pointCounter")]
    public void Generate_InvalidCoefficientA_ThrowsBeforePointCounter()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] aPlusOne = ToBytes32(BignMath.FromLittleEndian(p) + 1);
        byte[] seed = BignHex.ToBytes(Seed256);

        bool counterCalled = false;
        BignPointCountHandler pointCounter = (_, _, _, _, _) =>
        {
            counterCalled = true;
            return false;
        };

        foreach (byte[] invalidA in new[] { new byte[32], p, aPlusOne })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.Generate(128, p, invalidA, seed, pointCounter))!;
            Assert.That(ex.Message, Does.StartWith("Коэффициент a должен удовлетворять условию 0 < a < p."));
        }

        ArgumentException lengthEx = Assert.Throws<ArgumentException>(() =>
            _service.Generate(128, p, new byte[31], seed, pointCounter))!;
        Assert.That(lengthEx.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."));

        Assert.That(counterCalled, Is.False);
    }

    [Test]
    [Description("AC-3 / EC-004: длина seed, отличная от 8 байт (0, 4, 7, 9), отклоняется до вызова pointCounter")]
    public void Generate_InvalidSeedLength_ThrowsEc004BeforePointCounter()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        bool counterCalled = false;

        BignPointCountHandler pointCounter = (_, _, _, _, _) =>
        {
            counterCalled = true;
            return false;
        };

        foreach (int length in new[] { 0, 4, 7, 9 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.Generate(128, p, a, new byte[length], pointCounter))!;
            Assert.That(ex.Message, Does.StartWith("Параметр seed должен быть 8 байт (64 бит)."));
        }

        Assert.That(counterCalled, Is.False);
    }

    [Test]
    [Description("AC-3 / EC-005: передача pointCounter = null вызывает ArgumentNullException")]
    public void Generate_NullPointCounter_ThrowsEc005()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);

        ArgumentNullException ex = Assert.Throws<ArgumentNullException>(() =>
            _service.Generate(128, p, a, seed, (BignPointCountHandler)null!))!;
        Assert.That(ex.Message, Does.Contain("Обработчик вычисления порядка группы (pointCounter) не может быть null."));
    }

    [Test]
    [Description("AC-3 / EC-006: длина knownOrder, отличная от n байт, отклоняется до входа в цикл")]
    public void Generate_InvalidKnownOrderLength_ThrowsEc006()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);

        foreach (int length in new[] { 0, 31, 33 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.Generate(128, p, a, seed, new byte[length]))!;
            Assert.That(ex.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."));
        }
    }

    [Test]
    [Description("AC-3 / EC-007: предварительно отменённый CancellationToken прерывает Generate до вызова pointCounter")]
    public void Generate_PreCancelledToken_ThrowsOperationCanceledBeforePointCounter()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);
        bool counterCalled = false;

        BignPointCountHandler pointCounter = (_, _, _, _, _) =>
        {
            counterCalled = true;
            return false;
        };

        using CancellationTokenSource cts = new();
        cts.Cancel();

        Assert.That(() => _service.Generate(128, p, a, seed, pointCounter, cancellationToken: cts.Token),
            Throws.InstanceOf<OperationCanceledException>());
        Assert.That(counterCalled, Is.False);
    }

    [Test]
    [Description("AC-4: неквадратичный вычет b (IsQuadraticResidue = false) отбраковывает seed, не вызывая pointCounter, и seed увеличивается на 1")]
    public void Generate_NonResidueB_RejectsSeedAndIncrements()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] q = BignHex.ToBytes(Q256);
        IBignField field = BignFieldFactory.Create(p);

        // Ищем начальный seed, при котором b не является квадратичным вычетом (шаг 5),
        // а для следующего seed значение b уже принимается (вычет + несингулярная кривая).
        byte[] initialSeed = new byte[8];
        byte[] firstB;
        byte[] secondB;
        do
        {
            BignValidation.AddOneLe64(initialSeed);
            firstB = ComputeCoefficientB(p, a, initialSeed);
            secondB = ComputeCoefficientB(p, a, AddOne(initialSeed));
        } while (BignValidation.IsZero(firstB) || field.IsQuadraticResidue(firstB) ||
                 !IsAcceptableCoefficientB(field, a, secondB));

        List<(byte[] Seed, int Attempt)> rejected = new();
        int counterCalls = 0;

        BignPointCountHandler pointCounter = (pIn, aIn, bIn, qOut, ct) =>
        {
            counterCalls++;
            Assert.That(bIn.ToArray(), Is.EqualTo(secondB), "pointCounter вызывается только после принятия b");
            q.CopyTo(qOut);
            return true;
        };

        BignCurveParameters generated = _service.Generate(
            128, p, a, initialSeed, pointCounter,
            onSeedRejected: (s, attempt) => rejected.Add((s.ToArray(), attempt)));

        Assert.Multiple(() =>
        {
            Assert.That(counterCalls, Is.EqualTo(1));
            Assert.That(rejected.Count, Is.EqualTo(1));
            Assert.That(rejected[0].Seed, Is.EqualTo(initialSeed));
            Assert.That(rejected[0].Attempt, Is.EqualTo(1));
            Assert.That(generated.Seed.ToArray(), Is.EqualTo(AddOne(initialSeed)));
            Assert.That(generated.B.ToArray(), Is.EqualTo(secondB));
        });
    }

    [Test]
    [Description("AC-4: составной q и q = p отбраковываются на шаге 7 с инкрементом seed до получения корректного q")]
    public void Generate_CompositeOrderAndOrderEqualP_RejectsSeeds()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        // Начальный seed = 7 выбран так, чтобы b для seed, seed+1 и seed+2 был ненулевым
        // квадратичным вычетом с несингулярной кривой: тогда pointCounter вызывается на каждой
        // итерации (шаг 6), а отбраковка происходит именно на проверке q (шаг 7).
        byte[] seed = new byte[8];
        seed[0] = 7;
        byte[] q = BignHex.ToBytes(Q256);

        byte[] compositeQ = Enumerable.Repeat((byte)0xFF, 32).ToArray(); // 2^256 - 1 — составное
        byte[] orderEqualP = (byte[])p.Clone();
        List<(byte[] Seed, int Attempt)> rejected = new();
        int counterCalls = 0;

        BignPointCountHandler pointCounter = (pIn, aIn, bIn, qOut, ct) =>
        {
            counterCalls++;
            switch (counterCalls)
            {
                case 1:
                    compositeQ.CopyTo(qOut);
                    return true;
                case 2:
                    orderEqualP.CopyTo(qOut);
                    return true;
                default:
                    q.CopyTo(qOut);
                    return true;
            }
        };

        BignCurveParameters generated = _service.Generate(
            128, p, a, seed, pointCounter,
            onSeedRejected: (s, attempt) => rejected.Add((s.ToArray(), attempt)));

        Assert.Multiple(() =>
        {
            Assert.That(counterCalls, Is.EqualTo(3));
            Assert.That(rejected.Select(r => r.Attempt), Is.EqualTo(new[] { 1, 2 }));
            Assert.That(rejected[0].Seed, Is.EqualTo(seed));
            Assert.That(rejected[1].Seed, Is.EqualTo(AddOne(seed)));
            Assert.That(generated.Seed.ToArray(), Is.EqualTo(AddOne(AddOne(seed))));
            Assert.That(generated.Q.ToArray(), Is.EqualTo(q));
        });
    }

    [Test]
    [Description("AC-4: возврат false из BignPointCountHandler отбраковывает seed; q без старшего бита также отбраковывается")]
    public void Generate_PointCounterFalseAndLowOrder_RejectsSeeds()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        // Seed = 7: b для трёх подряд идущих seed принимается на шаге 5, поэтому
        // pointCounter вызывается на каждой итерации, а отбраковка идёт по шагу 6–7.
        byte[] seed = new byte[8];
        seed[0] = 7;
        byte[] q = BignHex.ToBytes(Q256);
        List<int> attempts = new();
        int counterCalls = 0;

        BignPointCountHandler pointCounter = (_, _, _, qOut, _) =>
        {
            counterCalls++;
            if (counterCalls == 1)
                return false;

            if (counterCalls == 2)
            {
                q.CopyTo(qOut);
                qOut[^1] &= 0x7F; // q ≤ 2^(2l-1)
                return true;
            }

            q.CopyTo(qOut);
            return true;
        };

        BignCurveParameters generated = _service.Generate(
            128, p, a, seed, pointCounter,
            onSeedRejected: (_, attempt) => attempts.Add(attempt));

        Assert.Multiple(() =>
        {
            Assert.That(counterCalls, Is.EqualTo(3));
            Assert.That(attempts, Is.EqualTo(new[] { 1, 2 }));
            Assert.That(generated.Seed.ToArray(), Is.EqualTo(AddOne(AddOne(seed))));
        });
    }

    [Test]
    [Description("AC-4 / BR-5: q с малым порядком вложения (p^3 ≡ 1 mod q) отбраковывается проверкой MOV в bign-genec")]
    public void Generate_OrderFailingMovCheck_RejectsSeed()
    {
        (byte[] p, byte[] a, byte[] q, _) = MovPair.Value;
        byte[] seed = new byte[8];
        using CancellationTokenSource cts = new();
        List<int> attempts = new();

        void OnRejected(ReadOnlySpan<byte> rejectedSeed, int attempt)
        {
            attempts.Add(attempt);
            cts.Cancel();
        }

        Assert.That(() => _service.Generate(128, p, a, seed, q, OnRejected, cts.Token),
            Throws.InstanceOf<OperationCanceledException>());
        Assert.That(attempts, Is.EqualTo(new[] { 1 }), "q отклонён на шаге 7 до отмены следующей итерации");
    }

    [Test]
    [Description("AC-4: переполнение seed = FF…FF переходит в 00…00 по модулю 2^64 при отбраковке")]
    public void Generate_SeedWrapAround_FfToZero()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] q = BignHex.ToBytes(Q256);
        IBignField field = BignFieldFactory.Create(p);
        byte[] maxSeed = Enumerable.Repeat((byte)0xFF, 8).ToArray();
        byte[] zeroSeed = new byte[8];
        byte[] oneSeed = new byte[8];
        oneSeed[0] = 1;

        byte[] expectedMaxB = ComputeCoefficientB(p, a, maxSeed);
        byte[] expectedZeroB = ComputeCoefficientB(p, a, zeroSeed);
        byte[] expectedOneB = ComputeCoefficientB(p, a, oneSeed);

        // Для p и a из Прил. Б.1 значения b при seed = FF…FF и seed = 00…00 не являются
        // квадратичными вычетами (шаг 5), поэтому pointCounter вызывается только на seed = 01…00.
        Assert.Multiple(() =>
        {
            Assert.That(IsAcceptableCoefficientB(field, a, expectedMaxB), Is.False, "b(FF…FF) отбраковывается на шаге 5");
            Assert.That(IsAcceptableCoefficientB(field, a, expectedZeroB), Is.False, "b(00…00) отбраковывается на шаге 5");
            Assert.That(IsAcceptableCoefficientB(field, a, expectedOneB), Is.True, "b(01…00) принимается");
        });

        List<byte[]> rejectedSeeds = new();
        int counterCalls = 0;

        BignPointCountHandler pointCounter = (_, _, bIn, qOut, _) =>
        {
            counterCalls++;
            Assert.That(bIn.ToArray(), Is.EqualTo(expectedOneB), "после переполнения FF…FF перебирается seed = 00…00, затем 01…00");
            q.CopyTo(qOut);
            return true;
        };

        BignCurveParameters generated = _service.Generate(
            128, p, a, maxSeed, pointCounter,
            onSeedRejected: (s, _) => rejectedSeeds.Add(s.ToArray()));

        Assert.Multiple(() =>
        {
            Assert.That(rejectedSeeds.Count, Is.EqualTo(2));
            Assert.That(rejectedSeeds[0], Is.EqualTo(maxSeed), "первый отклонён seed = FF…FF");
            Assert.That(rejectedSeeds[1], Is.EqualTo(zeroSeed), "сразу после FF…FF перебирается seed = 00…00 (сложение по модулю 2^64)");
            Assert.That(counterCalls, Is.EqualTo(1));
            Assert.That(generated.Seed.ToArray(), Is.EqualTo(oneSeed));
            Assert.That(generated.B.ToArray(), Is.EqualTo(expectedOneB));
        });
    }

    [Test]
    [Description("AC-4 / EC-007: отмена CancellationToken во время перебора вызывает OperationCanceledException с переданным токеном")]
    public void Generate_CancellationDuringLoop_ThrowsOperationCanceled()
    {
        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] seed = BignHex.ToBytes(Seed256);
        using CancellationTokenSource cts = new();

        BignPointCountHandler pointCounter = (_, _, _, _, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            cts.Cancel();
            return false;
        };

        OperationCanceledException ex = Assert.Throws<OperationCanceledException>(() =>
            _service.Generate(128, p, a, seed, pointCounter, cancellationToken: cts.Token))!;
        Assert.That(ex.CancellationToken, Is.EqualTo(cts.Token));
    }

    [Test]
    [Description("AC-5: каждый математический мутант валидных параметров кривой возвращает false из bign-valec без исключений")]
    public void Validate_Mutants_ReturnFalseWithoutThrowing()
    {
        BignCurveParameters source = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        Assert.That(_service.Validate(source), Is.True, "исходный набор валиден");

        byte[] p = source.P.ToArray();
        byte[] q = source.Q.ToArray();
        IBignField field = BignFieldFactory.Create(p);

        byte[] compositeMax = Enumerable.Repeat((byte)0xFF, 32).ToArray();
        byte[] pMod4Is1 = ToBytes32(BignMath.FromLittleEndian(p) + 2);
        byte[] pLowTopBit = (byte[])p.Clone();
        pLowTopBit[^1] &= 0x7F;

        byte[] qLowTopBit = (byte[])q.Clone();
        qLowTopBit[^1] &= 0x7F;

        (byte[] movP, byte[] movA, byte[] movQ, int movExponent) = MovPair.Value;
        BigInteger movPBig = BignMath.FromLittleEndian(movP);
        BigInteger movQBig = BignMath.FromLittleEndian(movQ);
        Assert.Multiple(() =>
        {
            Assert.That(BigInteger.ModPow(movPBig, movExponent, movQBig).IsOne, Is.True, "p^e ≡ 1 (mod q)");
            Assert.That(BigInteger.ModPow(movPBig, 1, movQBig).IsOne, Is.False, "p ≢ 1 (mod q)");
        });

        byte[] singularA = ToBytes32(BignMath.FromLittleEndian(p) - 12);
        byte[] singularB = ToBytes32(16);
        Assert.That(field.IsQuadraticResidue(singularB), Is.True, "b = 16 — квадратичный вычет, сингулярность изолируется дискриминантом");

        byte[] nonResidueB = ToBytes32(2);
        while (field.IsQuadraticResidue(nonResidueB))
            nonResidueB = ToBytes32(BignMath.FromLittleEndian(nonResidueB) + 1);

        byte[] alteredB = source.B.ToArray();
        alteredB[0] ^= 0x01;

        byte[] alteredSeed = source.Seed.ToArray();
        alteredSeed[0] ^= 0x01;

        byte[] nonzeroGx = source.Gx.ToArray();
        nonzeroGx[0] = 1;

        byte[] oppositeGy = new byte[32];
        field.Negate(source.Gy, oppositeGy);

        byte[] alteredGy = source.Gy.ToArray();
        alteredGy[0]++;

        byte[] nextPrimeQ = FindNextValidOrder(p, q);
        BignCurveContext.GetOrCreate(source).Curve.MultiplyScalar(
            nextPrimeQ, source.Gx, source.Gy, false, new byte[32], new byte[32], out bool nonTorsionInfinity);
        Assert.That(nonTorsionInfinity, Is.False, "мутант изолирует именно проверку q·G ≠ O");

        List<(string Name, BignCurveParameters Mutant)> mutants = new()
        {
            ("составной p (2^256 - 1)", WithOverrides(source, p: compositeMax)),
            ("p ≡ 1 (mod 4)", WithOverrides(source, p: pMod4Is1)),
            ("p со сброшенным старшим битом", WithOverrides(source, p: pLowTopBit)),
            ("составной q (2^256 - 1)", WithOverrides(source, q: compositeMax)),
            ("q = p", WithOverrides(source, q: p)),
            ("q со сброшенным старшим битом", WithOverrides(source, q: qLowTopBit)),
            ($"MOV: p^{movExponent} ≡ 1 (mod q)", WithOverrides(source, p: movP, a: movA, b: ToBytes32(1), q: movQ)),
            ("a = 0", WithOverrides(source, a: new byte[32])),
            ("a = p", WithOverrides(source, a: p)),
            ("b = 0", WithOverrides(source, b: new byte[32])),
            ("b ≥ p (2^256 - 1)", WithOverrides(source, b: compositeMax)),
            ("b не совпадает с B̄ mod p", WithOverrides(source, b: alteredB)),
            ("неверный seed", WithOverrides(source, seed: alteredSeed)),
            ("сингулярная кривая (a = p - 12, b = 16)", WithOverrides(source, a: singularA, b: singularB)),
            ("b — неквадратичный вычет", WithOverrides(source, b: nonResidueB)),
            ("x_G ≠ 0", WithOverrides(source, gx: nonzeroGx)),
            ("y_G = p - y_G (противоположный корень)", WithOverrides(source, gy: oppositeGy)),
            ("y_G изменено на +1", WithOverrides(source, gy: alteredGy)),
            ("q·G ≠ O (простое q' ≠ q)", WithOverrides(source, q: nextPrimeQ))
        };

        foreach ((string name, BignCurveParameters mutant) in mutants)
        {
            Assert.That(_service.Validate(mutant), Is.False, name);
        }
    }

    [Test]
    [Description("AC-5 / EC-004: bign-valec отклоняет null и параметры с длиной seed ≠ 8 байт явными исключениями")]
    public void Validate_InvalidFormat_ThrowsArgumentException()
    {
        Assert.That(() => _service.Validate(null!), Throws.ArgumentNullException);

        byte[] p = BignHex.ToBytes(P256);
        byte[] a = BignHex.ToBytes(A256);
        byte[] b = BignHex.ToBytes(B256);
        byte[] q = BignHex.ToBytes(Q256);
        byte[] gy = BignHex.ToBytes(YG256);

        Assert.That(() => new BignCurveParameters(128, p, a, b, new byte[7], new byte[32], gy, q),
            Throws.ArgumentException.With.Message.StartsWith("Параметр seed должен быть 8 байт (64 бит)."));
        Assert.That(() => new BignCurveParameters(128, p, a, b, new byte[8], new byte[31], gy, q),
            Throws.ArgumentException.With.Message.StartsWith("Операнд должен быть 32 байт (2l бит)."));
    }

    private static BignCurveParameters WithOverrides(
        BignCurveParameters source,
        byte[]? p = null,
        byte[]? a = null,
        byte[]? b = null,
        byte[]? seed = null,
        byte[]? gx = null,
        byte[]? gy = null,
        byte[]? q = null)
        => new(
            source.Level,
            p ?? source.P.ToArray(),
            a ?? source.A.ToArray(),
            b ?? source.B.ToArray(),
            seed ?? source.Seed.ToArray(),
            gx ?? source.Gx.ToArray(),
            gy ?? source.Gy.ToArray(),
            q ?? source.Q.ToArray(),
            source.Cofactor);

    private static byte[] AddOne(byte[] seed)
    {
        byte[] copy = (byte[])seed.Clone();
        BignValidation.AddOneLe64(copy);
        return copy;
    }

    private static byte[] ToBytes32(BigInteger value)
    {
        byte[] result = new byte[32];
        BignMath.ToLittleEndian(value, result);
        return result;
    }

    private static byte[] ComputeCoefficientB(ReadOnlySpan<byte> p, ReadOnlySpan<byte> a, ReadOnlySpan<byte> seed)
    {
        int n = p.Length;
        Span<byte> t = stackalloc byte[2 * n];
        Span<byte> input = stackalloc byte[2 * n + 8];
        Span<byte> wide = stackalloc byte[64];
        Span<byte> nextSeed = stackalloc byte[8];
        byte[] b = new byte[n];

        try
        {
            p.CopyTo(t);
            a.CopyTo(t[n..]);
            t.CopyTo(input);
            seed.CopyTo(input[(2 * n)..]);

            IBelTHash hash = BelTHashFactory.Create();
            hash.ComputeHash(input, wide[..32]);

            seed.CopyTo(nextSeed);
            BignValidation.AddOneLe64(nextSeed);
            nextSeed.CopyTo(input[(2 * n)..]);
            hash.ComputeHash(input, wide[32..]);

            BignFieldFactory.Create(p).Reduce(wide, b);
            return b;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(t);
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(wide);
            CryptographicOperations.ZeroMemory(nextSeed);
        }
    }

    private static bool IsAcceptableCoefficientB(IBignField field, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (BignValidation.IsZero(b) || !field.IsQuadraticResidue(b))
            return false;

        try
        {
            BignCurveFactory.Create(field, a, b);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static byte[] FindNextValidOrder(byte[] p, byte[] currentQ)
    {
        BigInteger pBig = BignMath.FromLittleEndian(p);
        for (BigInteger candidate = BignMath.FromLittleEndian(currentQ) + 2;
             candidate < (BigInteger.One << 256);
             candidate += 2)
        {
            if (!BignMath.IsProbablePrime(candidate) || candidate == pBig)
                continue;

            BigInteger value = pBig % candidate;
            bool movOk = true;
            for (int m = 1; m <= 50; m++)
            {
                if (value.IsOne)
                {
                    movOk = false;
                    break;
                }
                value = value * (pBig % candidate) % candidate;
            }

            if (movOk)
                return ToBytes32(candidate);
        }

        throw new InvalidOperationException("Не удалось найти простой порядок q' для проверки q·G ≠ O.");
    }

    private static (byte[] P, byte[] A, byte[] Q, int Exponent) BuildMovVulnerablePair()
    {
        // Ищем простые p, q ∈ (2^255, 2^256) с q ≡ 1 (mod 3) и нетривиальным кубическим
        // корнем r = 2^((q-1)/3) mod q: p = q + r даёт p^3 ≡ 1 (mod q), а p = 2q - r даёт p^6 ≡ 1 (mod q)
        BigInteger limit = BigInteger.One << 255;
        BigInteger upper = BigInteger.One << 256;

        for (BigInteger q = limit + 1; q < limit + 5_000_000; q += 2)
        {
            if (q % 6 != 1 || !BignMath.IsProbablePrime(q))
                continue;

            BigInteger r = BigInteger.ModPow(2, (q - 1) / 3, q);
            if (r.IsOne)
                continue;

            foreach ((BigInteger p, int exponent) in new[] { (q + r, 3), (2 * q - r, 6) })
            {
                if (p <= limit || p >= upper || p % 4 != 3 || !BignMath.IsProbablePrime(p))
                    continue;

                return (ToBytes32(p), ToBytes32(p - 3), ToBytes32(q), exponent);
            }
        }

        throw new InvalidOperationException("Не удалось построить пару простых (p, q) для проверки MOV.");
    }
}
