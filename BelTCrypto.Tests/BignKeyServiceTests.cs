using System.Diagnostics;
using System.Reflection;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Генерация ключевых пар bign-genkeypair (п. 6.2.2) и проверка открытых ключей bign-valpubkey (п. 6.2.3)")]
public class BignKeyServiceTests
{
    private const string Key001Message = "Личный ключ d должен быть числом из диапазона [1, q-1].";
    private const string Key002Message = "Открытый ключ должен состоять из 2n байт (координаты x и y по n байт).";
    private const string Key003Message = "Порядок q должен удовлетворять условию 2^(2l-1) < q < 2^(2l) (n = 32, 48 или 64 байта).";
    private const string Key004Message = "Обработчик источника случайности (randomFill) не может быть null.";

    // Прил. Г.1: эталон генерации ключевой пары для bign-curve256v1
    private const string G1D =
        "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string G1Qx =
        "BD1A5650 179D79E0 3FCEE49D 4C2BD5DD F54CE46D 0CF11E4F F87BF7A8 90857FD0";
    private const string G1Qy =
        "7AC6A603 61E8C817 3491686D 461B2826 190C2EDA 5909054A 9AB84D2A B9D99A90";

    // Прил. Г.2: эталон умножения k·G для bign-curve256v1
    private const string G2K =
        "4C0E74B2 CD5811AD 21F23DE7 E0FA742C 3ED6EC48 3C461CE1 5C33A77A A308B7D2";
    private const string G2Rx =
        "CCEEF1A3 13A40664 9D15DA0A 851D486A 695B641B 20611776 252FFDCE 39C71060";
    private const string G2Ry =
        "7C9EA1F3 3C23D20D FCB8485A 88BE6523 A28ECC32 15B47FA2 89D6C9BE 1CE837C0";

    private IBignKeyService _service = null!;

    [SetUp]
    public void SetUp() => _service = BignKeyServiceFactory.Create();

    private static IEnumerable<TestCaseData> BuiltinCurveCases()
    {
        yield return new TestCaseData(
            BignNamedCurve.Curve256V1, 128,
            "43FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF",
            "936A5104 18CF291E 52F608C4 66399178 5D83D651 A3C9E45C 9FD616FB 3CFCF76B",
            "07663D26 99BF5A7E FC4DFB0D D68E5CD9 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
        yield return new TestCaseData(
            BignNamedCurve.Curve384V1, 192,
            "C3FEFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF",
            "51C433F7 31CB5EEA F9422A6B 273E4084 55D3B166 9EE74905 A0FF86DC 119A723A " +
            "89BF2D43 7E113063 9E9E2EA8 2482435D",
            "B7A70CF3 3FDCB73D 0AFFA4A6 E7DA4680 BB7BAF73 03C4CC6C FEFFFFFF FFFFFFFF " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
        yield return new TestCaseData(
            BignNamedCurve.Curve512V1, 256,
            "C7FDFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF",
            "BDEDEFCE 6FAE92B7 040D4CC9 B983AA67 6122E8EE 957377FF D26FFA0E E2DD7369 " +
            "DACACC00 1BF8EDD2 E2BC61B3 B341ABB0 AB8FD1A0 F7E682B1 817603E4 7AFF26A8",
            "F18E060D 49ADFFDC 32DF5695 E5CA1B36 F413212E B0EB6BF2 4E009801 2C09C0B2 " +
            "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF");
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-6: генерация пары (d, Q = d·G) для всех трёх кривых — длины n и 2n, 1 ≤ d < q, валидный Q, уникальность пар")]
    public void GenerateKeyPair_AllBuiltinCurves_ProducesValidDistinctPairs(
        BignNamedCurve curve, int level, string pHex, string gyHex, string qHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        int n = level / 4;
        byte[] q = BignHex.ToBytes(qHex);
        byte[] d1 = new byte[n];
        byte[] publicKey1 = new byte[2 * n];
        byte[] d2 = new byte[n];
        byte[] publicKey2 = new byte[2 * n];

        _service.GenerateKeyPair(parameters, d1, publicKey1);
        _service.GenerateKeyPair(curve, d2, publicKey2);

        Assert.Multiple(() =>
        {
            Assert.That(d1, Has.Length.EqualTo(n));
            Assert.That(publicKey1, Has.Length.EqualTo(2 * n));
            Assert.That(BignValidation.IsZero(d1), Is.False, "d1 ≠ 0");
            Assert.That(BignValidation.CompareLittleEndian(d1, q), Is.LessThan(0), "d1 < q");
            Assert.That(_service.ValidatePublicKey(parameters, publicKey1), Is.True, "Q1 принадлежит кривой");

            Assert.That(BignValidation.IsZero(d2), Is.False, "d2 ≠ 0");
            Assert.That(BignValidation.CompareLittleEndian(d2, q), Is.LessThan(0), "d2 < q");
            Assert.That(_service.ValidatePublicKey(parameters, publicKey2), Is.True, "Q2 принадлежит кривой");

            Assert.That(d2, Is.Not.EqualTo(d1), "Две подряд сгенерированные пары имеют разные d");
            Assert.That(publicKey2, Is.Not.EqualTo(publicKey1), "Две подряд сгенерированные пары имеют разные Q");
        });

        byte[] recomputed = new byte[2 * n];
        _service.ComputePublicKey(parameters, d1, recomputed);
        Assert.That(recomputed, Is.EqualTo(publicKey1), "Q = d·G совпадает с ComputePublicKey");

        using BignKeyPair pairFromParameters = _service.GenerateKeyPair(parameters);
        using BignKeyPair pairFromCurve = _service.GenerateKeyPair(curve);

        Assert.Multiple(() =>
        {
            Assert.That(pairFromParameters.PrivateKey.Length, Is.EqualTo(n));
            Assert.That(pairFromParameters.PublicKey.Length, Is.EqualTo(2 * n));
            Assert.That(pairFromParameters.Qx.ToArray(), Is.EqualTo(pairFromParameters.PublicKey[..n].ToArray()));
            Assert.That(pairFromParameters.Qy.ToArray(), Is.EqualTo(pairFromParameters.PublicKey[n..].ToArray()));
            Assert.That(_service.ValidatePublicKey(parameters, pairFromParameters.PublicKey), Is.True);

            Assert.That(pairFromCurve.PrivateKey.Length, Is.EqualTo(n));
            Assert.That(_service.ValidatePublicKey(parameters, pairFromCurve.PublicKey), Is.True);
            Assert.That(pairFromParameters.PrivateKey.ToArray(), Is.Not.EqualTo(pairFromCurve.PrivateKey.ToArray()));
        });
    }

    [Test]
    [Description("AC-6 / BR-7: метод отбраковки отклоняет кандидатов d = 0, d = q и d = 2^(2l) − 1, затирая буфер перед повторным заполнением")]
    public void GenerateKeyPair_RejectedCandidates_WipesAndRetriesUntilValid()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] q = parameters.Q.ToArray();
        byte[] zeroCandidate = new byte[32];
        byte[] maxCandidate = Enumerable.Repeat((byte)0xFF, 32).ToArray();
        byte[] acceptedCandidate = BignHex.ToBytes(G1D);

        byte[][] candidates = [zeroCandidate, q, maxCandidate, acceptedCandidate];
        int calls = 0;

        IBignKeyService injectedService = BignKeyServiceFactory.Create(destination =>
        {
            Assert.That(destination.Length, Is.EqualTo(32));
            if (calls > 0)
            {
                Assert.That(destination.ToArray(), Is.EqualTo(new byte[32]),
                    "Отклонённый кандидат должен быть затёрт перед повторным заполнением");
            }

            candidates[calls++ % candidates.Length].CopyTo(destination);
        });

        byte[] d = new byte[32];
        byte[] publicKey = new byte[64];
        injectedService.GenerateKeyPair(parameters, d, publicKey);

        Assert.Multiple(() =>
        {
            Assert.That(calls, Is.EqualTo(4), "Три невалидных кандидата отбракованы, четвёртый принят");
            Assert.That(d, Is.EqualTo(acceptedCandidate));
            Assert.That(publicKey[..32], Is.EqualTo(BignHex.ToBytes(G1Qx)));
            Assert.That(publicKey[32..], Is.EqualTo(BignHex.ToBytes(G1Qy)));
        });

        using BignKeyPair pair = injectedService.GenerateKeyPair(parameters);
        Assert.Multiple(() =>
        {
            Assert.That(calls, Is.EqualTo(8));
            Assert.That(pair.PrivateKey.ToArray(), Is.EqualTo(acceptedCandidate));
            Assert.That(pair.PublicKey.ToArray(), Is.EqualTo(publicKey));
        });
    }

    [Test]
    [Description("AC-6 / AC-14: при исключении из пользовательского BignRandomFillHandler буфер личного ключа вызывающего кода затирается")]
    public void GenerateKeyPair_WhenRandomFillThrows_WipesOutputPrivateKey()
    {
        int calls = 0;
        IBignKeyService throwingService = BignKeyServiceFactory.Create(destination =>
        {
            destination.Fill(++calls == 1 ? (byte)0xFF : (byte)0xAA);
            if (calls == 2)
                throw new InvalidOperationException("Сбой источника случайности.");
        });

        byte[] d = new byte[32];
        byte[] publicKey = new byte[64];

        Assert.That(() => throwingService.GenerateKeyPair(BignNamedCurve.Curve256V1, d, publicKey),
            Throws.TypeOf<InvalidOperationException>());
        Assert.That(d, Is.EqualTo(new byte[32]), "Частично заполненный или отклонённый d затёрт в finally");
    }

    [Test]
    [Description("KEY-004: передача null вместо BignRandomFillHandler в конструктор и фабрику выбрасывает ArgumentNullException")]
    public void BignKeyService_NullRandomFill_ThrowsKey004()
    {
        ArgumentNullException ctorEx = Assert.Throws<ArgumentNullException>(() => new BignKeyService(null!))!;
        Assert.That(ctorEx.Message, Does.StartWith(Key004Message));

        ArgumentNullException factoryEx = Assert.Throws<ArgumentNullException>(() => BignKeyServiceFactory.Create(null!))!;
        Assert.That(factoryEx.Message, Does.StartWith(Key004Message));
    }

    [Test]
    [Description("AC-6 / ARG-001 / KEY-002 / KEY-003: GenerateKeyPair валидирует длины буферов, верхний бит q и именованную кривую")]
    public void GenerateKeyPair_InvalidInputs_ThrowsContractErrors()
    {
        Assert.That(() => _service.GenerateKeyPair(null!, new byte[32], new byte[64]), Throws.ArgumentNullException);
        Assert.That(() => _service.GenerateKeyPair((BignNamedCurve)0, new byte[32], new byte[64]),
            Throws.ArgumentException.With.Message.StartsWith("Неизвестная именованная кривая bign."));

        foreach (int badLength in new[] { 0, 31, 33 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.GenerateKeyPair(BignNamedCurve.Curve256V1, new byte[badLength], new byte[64]))!;
            Assert.That(ex.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."), $"d.Length = {badLength}");
        }

        foreach (int badLength in new[] { 0, 63, 65 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.GenerateKeyPair(BignNamedCurve.Curve256V1, new byte[32], new byte[badLength]))!;
            Assert.That(ex.Message, Does.StartWith(Key002Message), $"publicKey.Length = {badLength}");
        }

        BignCurveParameters badOrder = WithOrder(BignNamedCurve.Curve256V1, new byte[32]);
        Assert.That(() => _service.GenerateKeyPair(badOrder, new byte[32], new byte[64]),
            Throws.ArgumentException.With.Message.StartsWith(Key003Message));
    }

    [Test]
    [Description("AC-7: детерминированное вычисление Q = d·G и R = k·G побитово совпадает с эталонами Прил. Г.1 и Г.2")]
    public void ComputePublicKey_AppendixG1AndG2Vectors_MatchStandard()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] publicKeyG1 = new byte[64];
        byte[] publicKeyG2 = new byte[64];
        byte[] viaNamedCurve = new byte[64];

        _service.ComputePublicKey(parameters, BignHex.ToBytes(G1D), publicKeyG1);
        _service.ComputePublicKey(parameters, BignHex.ToBytes(G2K), publicKeyG2);
        _service.ComputePublicKey(BignNamedCurve.Curve256V1, BignHex.ToBytes(G1D), viaNamedCurve);

        Assert.Multiple(() =>
        {
            Assert.That(publicKeyG1[..32], Is.EqualTo(BignHex.ToBytes(G1Qx)), "Г.1: Q.x");
            Assert.That(publicKeyG1[32..], Is.EqualTo(BignHex.ToBytes(G1Qy)), "Г.1: Q.y");
            Assert.That(publicKeyG2[..32], Is.EqualTo(BignHex.ToBytes(G2Rx)), "Г.2: R.x");
            Assert.That(publicKeyG2[32..], Is.EqualTo(BignHex.ToBytes(G2Ry)), "Г.2: R.y");
            Assert.That(viaNamedCurve, Is.EqualTo(publicKeyG1), "Перегрузка с BignNamedCurve даёт тот же результат");
        });
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-7: граничные значения d = 1 даёт G = (0, y_G), а d = q − 1 даёт (0, p − y_G) на всех кривых")]
    public void ComputePublicKey_BoundaryScalars_MatchBasePointOrOpposite(
        BignNamedCurve curve, int level, string pHex, string gyHex, string qHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        int n = level / 4;
        byte[] one = new byte[n];
        one[0] = 1;

        byte[] qMinusOne = BignHex.ToBytes(qHex);
        for (int i = 0; i < n; i++)
        {
            if (qMinusOne[i] > 0)
            {
                qMinusOne[i]--;
                break;
            }

            qMinusOne[i] = 0xFF;
        }

        byte[] publicKeyOne = new byte[2 * n];
        byte[] publicKeyQMinusOne = new byte[2 * n];
        _service.ComputePublicKey(parameters, one, publicKeyOne);
        _service.ComputePublicKey(parameters, qMinusOne, publicKeyQMinusOne);

        byte[] oppositeGy = new byte[n];
        BignCurveContext.GetOrCreate(parameters).Field.Negate(parameters.Gy, oppositeGy);

        Assert.Multiple(() =>
        {
            Assert.That(publicKeyOne[..n], Is.EqualTo(new byte[n]), "d = 1: x_Q = 0");
            Assert.That(publicKeyOne[n..], Is.EqualTo(BignHex.ToBytes(gyHex)), "d = 1: y_Q = y_G");

            Assert.That(publicKeyQMinusOne[..n], Is.EqualTo(new byte[n]), "d = q − 1: x_Q = 0");
            Assert.That(publicKeyQMinusOne[n..], Is.EqualTo(oppositeGy), "d = q − 1: y_Q = p − y_G");
        });
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-7 / KEY-001: личные ключи d = 0, d = q, d = q + 1 и d = 2^(2l) − 1 отклоняются с русским сообщением")]
    public void ComputePublicKey_OutOfRangePrivateKeys_ThrowsKey001(
        BignNamedCurve curve, int level, string pHex, string gyHex, string qHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        int n = level / 4;
        byte[] q = BignHex.ToBytes(qHex);
        byte[] qPlusOne = AddOne(q);
        byte[] maxValue = Enumerable.Repeat((byte)0xFF, n).ToArray();
        byte[] output = new byte[2 * n];

        foreach ((string name, byte[] invalidD) in new[]
        {
            ("d = 0", new byte[n]),
            ("d = q", q),
            ("d = q + 1", qPlusOne),
            ("d = 2^(2l) − 1", maxValue)
        })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.ComputePublicKey(parameters, invalidD, output))!;
            Assert.That(ex.Message, Does.StartWith(Key001Message), name);
        }
    }

    [Test]
    [Description("AC-7 / ARG-001 / KEY-002 / KEY-003: ComputePublicKey валидирует длины d и publicKey и верхний бит q")]
    public void ComputePublicKey_InvalidLengthsOrOrder_ThrowsContractErrors()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] one = new byte[32];
        one[0] = 1;

        foreach (int badLength in new[] { 0, 31, 33 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.ComputePublicKey(parameters, new byte[badLength], new byte[64]))!;
            Assert.That(ex.Message, Does.StartWith("Операнд должен быть 32 байт (2l бит)."));
        }

        foreach (int badLength in new[] { 0, 63, 65 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.ComputePublicKey(parameters, one, new byte[badLength]))!;
            Assert.That(ex.Message, Does.StartWith(Key002Message));
        }

        BignCurveParameters badOrder = WithOrder(BignNamedCurve.Curve256V1, new byte[32]);
        Assert.That(() => _service.ComputePublicKey(badOrder, one, new byte[64]),
            Throws.ArgumentException.With.Message.StartsWith(Key003Message));
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-8: базовая точка G = (0, y_G) с нулевой x-координатой и противоположная точка (0, p − y_G) принимаются на всех кривых")]
    public void ValidatePublicKey_BasePointAndOpposite_AllCurves_ReturnsTrue(
        BignNamedCurve curve, int level, string pHex, string gyHex, string qHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        int n = level / 4;
        byte[] gx = new byte[n];
        byte[] gy = BignHex.ToBytes(gyHex);
        byte[] oppositeGy = new byte[n];
        BignCurveContext.GetOrCreate(parameters).Field.Negate(gy, oppositeGy);

        Assert.Multiple(() =>
        {
            Assert.That(_service.ValidatePublicKey(parameters, gx, gy), Is.True, "G = (0, y_G) раздельные координаты");
            Assert.That(_service.ValidatePublicKey(parameters, Concatenate(gx, gy)), Is.True, "G = (0, y_G) единый буфер");
            Assert.That(_service.ValidatePublicKey(parameters, gx, oppositeGy), Is.True, "(0, p − y_G) раздельные координаты");
            Assert.That(_service.ValidatePublicKey(parameters, Concatenate(gx, oppositeGy)), Is.True, "(0, p − y_G) единый буфер");
        });
    }

    [Test]
    [Description("AC-8: эталонные точки Q из Прил. Г.1, R из Прил. Г.2 и сгенерированные ключи принимаются bign-valpubkey")]
    public void ValidatePublicKey_ReferenceAndGeneratedPoints_ReturnsTrue()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] q1x = BignHex.ToBytes(G1Qx);
        byte[] q1y = BignHex.ToBytes(G1Qy);
        byte[] r2x = BignHex.ToBytes(G2Rx);
        byte[] r2y = BignHex.ToBytes(G2Ry);

        Assert.Multiple(() =>
        {
            Assert.That(_service.ValidatePublicKey(parameters, q1x, q1y), Is.True, "Г.1 раздельные");
            Assert.That(_service.ValidatePublicKey(parameters, Concatenate(q1x, q1y)), Is.True, "Г.1 единый буфер");
            Assert.That(_service.ValidatePublicKey(parameters, r2x, r2y), Is.True, "Г.2 раздельные");
            Assert.That(_service.ValidatePublicKey(parameters, Concatenate(r2x, r2y)), Is.True, "Г.2 единый буфер");
        });

        using BignKeyPair generated = _service.GenerateKeyPair(BignNamedCurve.Curve256V1);
        Assert.That(_service.ValidatePublicKey(parameters, generated.Qx, generated.Qy), Is.True, "Сгенерированный ключ");
    }

    [Test]
    [Description("AC-9: смещение координат на ±1 (mod p), координаты ≥ p (p, 2^(2l) − 1) и точка (0, 0) возвращают false без исключений")]
    public void ValidatePublicKey_TamperedAndOutOfFieldPoints_ReturnsFalse()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        BignCurveContext context = BignCurveContext.GetOrCreate(parameters);
        int n = parameters.OperandBytes;
        byte[] x = BignHex.ToBytes(G1Qx);
        byte[] y = BignHex.ToBytes(G1Qy);
        byte[] one = new byte[n];
        one[0] = 1;

        byte[] xPlus = new byte[n];
        byte[] xMinus = new byte[n];
        byte[] yPlus = new byte[n];
        byte[] yMinus = new byte[n];
        context.Field.Add(x, one, xPlus);
        context.Field.Sub(x, one, xMinus);
        context.Field.Add(y, one, yPlus);
        context.Field.Sub(y, one, yMinus);

        byte[] maxValue = Enumerable.Repeat((byte)0xFF, n).ToArray();
        byte[] p = parameters.P.ToArray();
        byte[] zeros = new byte[n];

        foreach ((string name, byte[] xBad, byte[] yBad) in new[]
        {
            ("x + 1 (mod p)", xPlus, y),
            ("x − 1 (mod p)", xMinus, y),
            ("y + 1 (mod p)", x, yPlus),
            ("y − 1 (mod p)", x, yMinus),
            ("(p, y_Q)", p, y),
            ("(x_Q, p)", x, p),
            ("(2^256 − 1, y_Q)", maxValue, y),
            ("(x_Q, 2^256 − 1)", x, maxValue),
            ("(0, 0)", zeros, zeros),
            ("(p, y_G)", p, parameters.Gy.ToArray()),
            ("(0, p)", zeros, p)
        })
        {
            Assert.Multiple(() =>
            {
                Assert.That(_service.ValidatePublicKey(parameters, xBad, yBad), Is.False, name + " (раздельные)");
                Assert.That(_service.ValidatePublicKey(parameters, Concatenate(xBad, yBad)), Is.False, name + " (единый буфер)");
            });
        }
    }

    [Test]
    [TestCaseSource(nameof(BuiltinCurveCases))]
    [Description("AC-9 / KEY-002 / ARG-001: ValidatePublicKey отклоняет неверные длины единого буфера (KEY-002) и раздельных координат (ARG-001)")]
    public void ValidatePublicKey_InvalidBufferLengths_ThrowsKey002AndArg001(
        BignNamedCurve curve, int level, string pHex, string gyHex, string qHex)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        int n = level / 4;

        Assert.That(() => _service.ValidatePublicKey(null!, new byte[2 * n]), Throws.ArgumentNullException);
        Assert.That(() => _service.ValidatePublicKey(null!, new byte[n], new byte[n]), Throws.ArgumentNullException);

        foreach (int badLength in new[] { 0, n, 2 * n - 1, 2 * n + 1 })
        {
            ArgumentException ex = Assert.Throws<ArgumentException>(() =>
                _service.ValidatePublicKey(parameters, new byte[badLength]))!;
            Assert.That(ex.Message, Does.StartWith(Key002Message), $"publicKey.Length = {badLength}");
        }

        foreach (int badLength in new[] { 0, n - 1, n + 1 })
        {
            ArgumentException exX = Assert.Throws<ArgumentException>(() =>
                _service.ValidatePublicKey(parameters, new byte[badLength], new byte[n]))!;
            Assert.That(exX.Message, Does.StartWith($"Операнд должен быть {n} байт (2l бит)."), $"xQ.Length = {badLength}");

            ArgumentException exY = Assert.Throws<ArgumentException>(() =>
                _service.ValidatePublicKey(parameters, new byte[n], new byte[badLength]))!;
            Assert.That(exY.Message, Does.StartWith($"Операнд должен быть {n} байт (2l бит)."), $"yQ.Length = {badLength}");
        }
    }

    [Test]
    [Description("BignKeyPair.Dispose: затирает закреплённый массив личного ключа, идемпотентен и блокирует доступ к свойствам")]
    public void BignKeyPair_Dispose_WipesPrivateKeyAndBlocksFurtherAccess()
    {
        byte[] d = BignHex.ToBytes(G1D);
        byte[] publicKey = Concatenate(BignHex.ToBytes(G1Qx), BignHex.ToBytes(G1Qy));

        BignKeyPair pair = new(d, publicKey);
        FieldInfo privateField = typeof(BignKeyPair)
            .GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        byte[] pinnedPrivateKey = (byte[])privateField.GetValue(pair)!;

        Assert.Multiple(() =>
        {
            Assert.That(pinnedPrivateKey, Is.Not.SameAs(d), "Личный ключ скопирован в собственный pinned-массив");
            Assert.That(pinnedPrivateKey, Is.EqualTo(d));
            Assert.That(pair.PrivateKey.ToArray(), Is.EqualTo(d));
            Assert.That(pair.PublicKey.ToArray(), Is.EqualTo(publicKey));
        });

        pair.Dispose();

        Assert.Multiple(() =>
        {
            Assert.That(pinnedPrivateKey, Is.EqualTo(new byte[32]), "Pinned-массив затёрт через ZeroMemory");
            Assert.That(() => _ = pair.PrivateKey.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.PublicKey.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.Qx.Length, Throws.TypeOf<ObjectDisposedException>());
            Assert.That(() => _ = pair.Qy.Length, Throws.TypeOf<ObjectDisposedException>());
        });

        Assert.DoesNotThrow(pair.Dispose, "Повторный Dispose идемпотентен");
    }

    [Test]
    [Description("AC-6 / AC-14: производительность генерации пары и bign-valpubkey на bign-curve256v1 укладывается в 50 мс")]
    public void GenerateAndValidate_Curve256V1_AverageUnder50Ms()
    {
        const int iterations = 10;
        long totalMs = 0;

        for (int i = 0; i < iterations; i++)
        {
            var stopwatch = Stopwatch.StartNew();
            using BignKeyPair pair = _service.GenerateKeyPair(BignNamedCurve.Curve256V1);
            bool valid = _service.ValidatePublicKey(BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1), pair.PublicKey);
            stopwatch.Stop();
            totalMs += stopwatch.ElapsedMilliseconds;
            Assert.That(valid, Is.True);
        }

        double average = (double)totalMs / iterations;
        TestContext.Out.WriteLine($"Среднее время bign-genkeypair + bign-valpubkey: {average:F1} мс ({iterations} итераций)");
        Assert.That(average, Is.LessThan(50));
    }

    private static BignCurveParameters WithOrder(BignNamedCurve curve, byte[] q)
    {
        BignCurveParameters source = BignCurveParametersFactory.Get(curve);
        return new BignCurveParameters(
            source.Level,
            source.P.ToArray(),
            source.A.ToArray(),
            source.B.ToArray(),
            source.Seed.ToArray(),
            source.Gx.ToArray(),
            source.Gy.ToArray(),
            q,
            source.Cofactor);
    }

    private static byte[] Concatenate(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        byte[] result = new byte[x.Length + y.Length];
        x.CopyTo(result);
        y.CopyTo(result.AsSpan(x.Length));
        return result;
    }

    private static byte[] AddOne(ReadOnlySpan<byte> value)
    {
        byte[] result = value.ToArray();
        for (int i = 0; i < result.Length; i++)
        {
            result[i]++;
            if (result[i] != 0)
                break;
        }

        return result;
    }
}
