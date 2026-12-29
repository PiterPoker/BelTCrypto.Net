using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты генерации одноразовых паролей HOTP (СТБ 34.101.47-2017, Приложение Б, таблица Table.HOTP).
/// </summary>
[TestFixture]
public class OtpHotpTests
{
    private static readonly byte[] Key = Convert.FromHexString(
        "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6");

    private IOtpHotp _hotp = null!;

    [SetUp]
    public void SetUp() => _hotp = OtpHotpFactory.Create();

    [Test]
    [Description("Table.HOTP: C = BE32971343FC9A48, d = 8")]
    public void GenerateHotp_Vector1_ReturnsExpectedPassword()
    {
        string r = _hotp.GenerateHotp(Key, 0xBE32971343FC9A48UL, 8);
        Assert.That(r, Is.EqualTo("21157984"));
    }

    [Test]
    [Description("Table.HOTP: C = BE32971343FC9A49, d = 8")]
    public void GenerateHotp_Vector2_ReturnsExpectedPassword()
    {
        string r = _hotp.GenerateHotp(Key, 0xBE32971343FC9A49UL, 8);
        Assert.That(r, Is.EqualTo("17877985"));
    }

    [Test]
    [Description("Table.HOTP: C = BE32971343FC9A4A, d = 8")]
    public void GenerateHotp_Vector3_ReturnsExpectedPassword()
    {
        string r = _hotp.GenerateHotp(Key, 0xBE32971343FC9A4AUL, 8);
        Assert.That(r, Is.EqualTo("26078636"));
    }

    [Test]
    public void GenerateHotp_CounterZero_ReturnsEightDigits()
    {
        string r = _hotp.GenerateHotp(Key, 0, 8);
        Assert.That(r, Has.Length.EqualTo(8));
        Assert.That(r, Does.Match("^[0-9]{8}$"));
    }

    [Test]
    public void GenerateHotp_CounterMax_ReturnsEightDigits()
    {
        string r = _hotp.GenerateHotp(Key, ulong.MaxValue, 8);
        Assert.That(r, Has.Length.EqualTo(8));
        Assert.That(r, Does.Match("^[0-9]{8}$"));
    }

    [Test]
    public void GenerateHotp_SupportsSixAndSevenDigits()
    {
        string r6 = _hotp.GenerateHotp(Key, 0xBE32971343FC9A48UL, 6);
        string r7 = _hotp.GenerateHotp(Key, 0xBE32971343FC9A48UL, 7);
        Assert.That(r6, Has.Length.EqualTo(6));
        Assert.That(r7, Has.Length.EqualTo(7));
        // Суффикс пароля меньшей длины совпадает с младшими цифрами пароля большей длины.
        Assert.That(r6, Is.EqualTo(r7[1..]));
    }

    [Test]
    public void GenerateHotp_ValueBelowLeadingDigit_PadsWithLeadingZeros()
    {
        // Граничный случай: R < 10^(d−1) — пароль дополняется ведущими нулями до d цифр.
        // Перебором находим первый счётчик, дающий пароль, начинающийся с нуля (детерминировано).
        ulong counter = 0;
        string r;
        do
        {
            r = _hotp.GenerateHotp(Key, counter++, 8);
        }
        while (r[0] != '0');

        Assert.That(r, Has.Length.EqualTo(8));
        Assert.That(r, Does.Match("^0[0-9]{7}$"));
        Assert.That(ulong.Parse(r), Is.LessThan(10_000_000UL));
    }

    [Test]
    public void GenerateHotp_InvalidDigits_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _hotp.GenerateHotp(Key, 0, 5));
        Assert.Throws<ArgumentException>(() => _hotp.GenerateHotp(Key, 0, 9));
    }

    [Test]
    public void GenerateHotp_EmptyKey_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _hotp.GenerateHotp(ReadOnlySpan<byte>.Empty, 0, 8));
    }

    [Test]
    public void GenerateHotp_SameInput_ReturnsSamePassword()
    {
        string r1 = _hotp.GenerateHotp(Key, 12345, 7);
        string r2 = _hotp.GenerateHotp(Key, 12345, 7);
        Assert.That(r1, Is.EqualTo(r2));
    }
}
