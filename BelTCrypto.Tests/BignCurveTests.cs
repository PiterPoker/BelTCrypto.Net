using System.Numerics;
using BelTCrypto.Core;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Операции над точками эллиптической кривой (СТБ 34.101.45-2013, п. 4.2.4)")]
public class BignCurveTests
{
    // Контрольная кривая E: y^2 = x^3 + 4x + 1 над F_7 (пример п. 4.2.4)
    private BignCurve _curve = null!;
    private byte[] _gX = null!;
    private byte[] _gY = null!;

    [SetUp]
    public void Setup()
    {
        var field = new BignField(new BigInteger(7));
        _curve = new BignCurve(field, new BigInteger(4), new BigInteger(1));
        _gX = [4];
        _gY = [2];
    }

    [Test]
    [Description("AC-4: кратные точки на E_{4,1}(F_7) совпадают с эталоном п. 4.2.4")]
    public void MultiplyScalar_F7Trace_MatchesStandard()
    {
        byte[] x = new byte[1];
        byte[] y = new byte[1];

        // 2G = (0, 1), 3G = (0, 6), 4G = (4, 5), 5G = O
        AssertPoint(2, 0, 1);
        AssertPoint(3, 0, 6);
        AssertPoint(4, 4, 5);

        _curve.MultiplyScalar([5], _gX, _gY, false, x, y, out bool infinity);
        Assert.That(infinity, Is.True, "5G должна быть точкой на бесконечности");

        void AssertPoint(int k, int expectedX, int expectedY)
        {
            _curve.MultiplyScalar([(byte)k], _gX, _gY, false, x, y, out bool inf);
            Assert.Multiple(() =>
            {
                Assert.That(inf, Is.False);
                Assert.That(x[0], Is.EqualTo(expectedX), $"{k}G.x");
                Assert.That(y[0], Is.EqualTo(expectedY), $"{k}G.y");
            });
        }
    }

    [Test]
    [Description("AC-4: точки кривой E_{4,1}(F_7) — полный набор из п. 4.2.4")]
    public void IsOnCurve_F7PointSet_MatchesStandard()
    {
        Assert.Multiple(() =>
        {
            Assert.That(_curve.IsOnCurve([0], [1]), Is.True);
            Assert.That(_curve.IsOnCurve([0], [6]), Is.True);
            Assert.That(_curve.IsOnCurve([4], [2]), Is.True);
            Assert.That(_curve.IsOnCurve([4], [5]), Is.True);
            Assert.That(_curve.IsOnCurve([1], [1]), Is.False);
            Assert.That(_curve.IsOnCurve([7], [1]), Is.False, "координата вне [0, p)");
        });
    }

    [Test]
    [Description("AC-8: точка на бесконечности — нейтральный элемент")]
    public void Add_InfinityRules()
    {
        byte[] x = new byte[1];
        byte[] y = new byte[1];

        Assert.Multiple(() =>
        {
            _curve.Add(_gX, _gY, false, [0], [0], true, x, y, out bool inf);
            Assert.That(inf, Is.False);
            Assert.That((x[0], y[0]), Is.EqualTo((4, 2)), "P + O = P");

            _curve.Add([0], [0], true, _gX, _gY, false, x, y, out inf);
            Assert.That(inf, Is.False);
            Assert.That((x[0], y[0]), Is.EqualTo((4, 2)), "O + P = P");

            _curve.Add([0], [0], true, [0], [0], true, x, y, out inf);
            Assert.That(inf, Is.True, "O + O = O");

            _curve.Double([0], [0], true, x, y, out inf);
            Assert.That(inf, Is.True, "2O = O");

            _curve.MultiplyScalar([0], _gX, _gY, false, x, y, out inf);
            Assert.That(inf, Is.True, "0 * P = O");
        });
    }

    [Test]
    [Description("AC-9: P + (-P) = O и удвоение точки с y = 0")]
    public void Add_InverseAndY0_Double()
    {
        byte[] x = new byte[1];
        byte[] y = new byte[1];

        // На E_{4,1}(F_7): (4, 2) + (4, 5) = O, так как 5 = -2 mod 7
        _curve.Add(_gX, _gY, false, [4], [5], false, x, y, out bool infinity);
        Assert.That(infinity, Is.True, "P + (-P) = O");

        // Кривая y^2 = x^3 + 1 над F_7 содержит точку (3, 0) с y = 0
        var field = new BignField(new BigInteger(7));
        var curve = new BignCurve(field, BigInteger.Zero, BigInteger.One);
        Assert.That(curve.IsOnCurve([3], [0]), Is.True);

        curve.Double([3], [0], false, x, y, out infinity);
        Assert.That(infinity, Is.True, "2 * (3, 0) = O");
    }

    [Test]
    [Description("CURVE-001: сингулярная кривая отклоняется")]
    public void Create_SingularCurve_Throws()
    {
        var field = new BignField(new BigInteger(7));

        // a = b = 0: 4a^3 + 27b^2 = 0
        ArgumentException ex = Assert.Throws<ArgumentException>(() => new BignCurve(field, BigInteger.Zero, BigInteger.Zero))!;
        Assert.That(ex.Message, Does.Contain("Кривая сингулярна"));
    }

    [Test]
    [Description("CURVE-002: точка не на кривой отклоняется")]
    public void Add_PointNotOnCurve_Throws()
    {
        byte[] x = new byte[1];
        byte[] y = new byte[1];

        ArgumentException ex = Assert.Throws<ArgumentException>(
            () => _curve.Add(_gX, _gY, false, [1], [1], false, x, y, out _))!;
        Assert.That(ex.Message, Does.Contain("Точка не принадлежит кривой"));
    }
}
