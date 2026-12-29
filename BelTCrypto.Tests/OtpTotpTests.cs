using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты генерации одноразовых паролей TOTP (СТБ 34.101.47-2017, Приложение Б, таблица Table.TOTP).
/// </summary>
[TestFixture]
public class OtpTotpTests
{
    private static readonly byte[] Key = Convert.FromHexString(
        "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6");

    private IOtpTotp _totp = null!;

    [SetUp]
    public void SetUp() => _totp = OtpTotpFactory.Create();

    [Test]
    [Description("Table.TOTP: t = 1449165288, T = 24152754, d = 8")]
    public void GenerateTotp_Vector1_ReturnsExpectedPassword()
    {
        Assert.That(_totp.GenerateTotp(Key, 1449165288, 0, 60, 8), Is.EqualTo("97660664"));
    }

    [Test]
    [Description("Table.TOTP: t = 1449165300, T = 24152755, d = 8")]
    public void GenerateTotp_Vector2_ReturnsExpectedPassword()
    {
        Assert.That(_totp.GenerateTotp(Key, 1449165300, 0, 60, 8), Is.EqualTo("94431522"));
    }

    [Test]
    [Description("Table.TOTP: t = 1449165419, T = 24152756, d = 8")]
    public void GenerateTotp_Vector3_ReturnsExpectedPassword()
    {
        Assert.That(_totp.GenerateTotp(Key, 1449165419, 0, 60, 8), Is.EqualTo("55973851"));
    }

    [Test]
    public void GenerateTotp_TimeBeforeT0_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _totp.GenerateTotp(Key, 59, 60, 60, 8));
    }

    [Test]
    public void GenerateTotp_ZeroTimeStep_ThrowsArgumentOutOfRangeException()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _totp.GenerateTotp(Key, 60, 0, 0, 8));
    }

    [Test]
    public void GenerateTotp_EmptyKey_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _totp.GenerateTotp(ReadOnlySpan<byte>.Empty, 60, 0, 60, 8));
    }

    [Test]
    public void GenerateTotp_InvalidDigits_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _totp.GenerateTotp(Key, 60, 0, 60, 9));
    }

    [Test]
    public void GenerateTotp_RoundingDownWithinWindow_ReturnsSamePassword()
    {
        // В пределах одного окна шага 60 с пароль постоянен (округление вниз):
        // окно T = 24152754 начинается с отметки 24152754·60 = 1449165240.
        string r1 = _totp.GenerateTotp(Key, 1449165240, 0, 60, 8);
        string r2 = _totp.GenerateTotp(Key, 1449165299, 0, 60, 8);
        Assert.That(r1, Is.EqualTo(r2));
    }

    [Test]
    public void GenerateTotp_NonZeroT0_ComputesRoundedMark()
    {
        // t = T0 + 2·30 → T = 2; эквивалентно TOTP с tUnix = 60, T0 = 0, Ts = 30.
        string r = _totp.GenerateTotp(Key, 120, 60, 30, 8);
        string reference = _totp.GenerateTotp(Key, 60, 0, 30, 8);
        Assert.That(r, Is.EqualTo(reference));
    }

    [Test]
    public void GenerateTotp_MarkZeroWindow_ReturnsPassword()
    {
        // t = T0 → T = 0.
        string r = _totp.GenerateTotp(Key, 0, 0, 30, 8);
        Assert.That(r, Has.Length.EqualTo(8));
        Assert.That(r, Does.Match("^[0-9]{8}$"));
    }

    [Test]
    public void GenerateTotp_SameInput_ReturnsSamePassword()
    {
        string r1 = _totp.GenerateTotp(Key, 1449165288, 0, 60, 7);
        string r2 = _totp.GenerateTotp(Key, 1449165288, 0, 60, 7);
        Assert.That(r1, Is.EqualTo(r2));
    }
}
