using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты генерации одноразовых паролей OCRA (СТБ 34.101.47-2017, Приложение Б, таблица Table.OCRA,
/// значения R — по Поправке docs/brng/spec/99Errata.tex).
/// </summary>
[TestFixture]
public class OtpOcraTests
{
    private const string DescriptorString = "OCRA-1:HOTP-HBELT-8:C-QN08-PHBELT-S064-T1M";

    private static readonly byte[] Key = Convert.FromHexString(
        "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6");
    private static readonly byte[] PasswordHash = Convert.FromHexString(
        "ABEF9725D4C5A83597A367D14494CC2542F20F659DDFECC961A3EC550CBA8C75");
    private static readonly byte[] SessionId = Convert.FromHexString(
        "B194BAC80A08F53B366D008E584A5DE48504FA9D1BB6C7AC252E72C202FDCE0D" +
        "5BE3D61217B96181FE6786AD716B890B5CB0C0FF33C356B835C405AED8E07F99");

    private IOtpOcra _ocra = null!;

    [SetUp]
    public void SetUp() => _ocra = OtpOcraFactory.Create();

    [Test]
    [Description("Table.OCRA (Поправка): Q = 21157984, C = BE32971343FC9A4B, T = 24152759")]
    public void Generate_Vector1_ReturnsExpectedPassword()
    {
        var d = OcraDescriptor.Create(DescriptorString);
        string r = _ocra.Generate(Key, d, "21157984"u8, 0xBE32971343FC9A4BUL,
            passwordHash: PasswordHash, sessionId: SessionId, timestamp: 24152759);
        Assert.That(r, Is.EqualTo("85199085"));
    }

    [Test]
    [Description("Table.OCRA (Поправка): Q = 1787798526078636, C = BE32971343FC9A4C, T = 24152769")]
    public void Generate_Vector2_ReturnsExpectedPassword()
    {
        var d = OcraDescriptor.Create(DescriptorString);
        string r = _ocra.Generate(Key, d, "1787798526078636"u8, 0xBE32971343FC9A4CUL,
            passwordHash: PasswordHash, sessionId: SessionId, timestamp: 24152769);
        Assert.That(r, Is.EqualTo("89873725"));
    }

    [Test]
    [Description("Table.OCRA (Поправка): Q = 2607863617877985, C = BE32971343FC9A4D, T = 24152770")]
    public void Generate_Vector3_ReturnsExpectedPassword()
    {
        var d = OcraDescriptor.Create(DescriptorString);
        string r = _ocra.Generate(Key, d, "2607863617877985"u8, 0xBE32971343FC9A4DUL,
            passwordHash: PasswordHash, sessionId: SessionId, timestamp: 24152770);
        Assert.That(r, Is.EqualTo("21318915"));
    }

    [Test]
    public void Generate_MinimalDescriptorWithoutOptionalParams_ReturnsDigits()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN04");
        string r = _ocra.Generate(Key, d, "1234"u8);
        Assert.That(r, Has.Length.EqualTo(6));
        Assert.That(r, Does.Match("^[0-9]{6}$"));
    }

    [Test]
    public void Generate_ChallengeMinAndMaxLength_ReturnsDigits()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-4:QA64");
        string r4 = _ocra.Generate(Key, d, "AB12"u8);
        Assert.That(r4, Has.Length.EqualTo(4));
        string challenge64 = new string('A', 64);
        string r64 = _ocra.Generate(Key, in d, System.Text.Encoding.ASCII.GetBytes(challenge64));
        Assert.That(r64, Has.Length.EqualTo(4));
    }

    [Test]
    public void Generate_SessionIdShorterThanDescriptor_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S064");
        Assert.Throws<ArgumentException>(() =>
            _ocra.Generate(Key, d, "12345678"u8, sessionId: new byte[63]));
    }

    [Test]
    public void Generate_SessionIdLongerThan512_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S512");
        Assert.Throws<ArgumentException>(() =>
            _ocra.Generate(Key, d, "12345678"u8, sessionId: new byte[513]));
    }

    [Test]
    public void Generate_ChallengeOutsideAlphabet_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        // Символ 'A' вне цифрового алфавита N.
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "1234A678"u8));
    }

    [Test]
    public void Generate_ChallengeWrongLength_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "123"u8));
        Assert.Throws<ArgumentException>(() =>
            _ocra.Generate(Key, d, System.Text.Encoding.ASCII.GetBytes(new string('1', 65))));
    }

    [Test]
    public void Generate_ChallengeLongerThanQueryLength_Accepted()
    {
        // Описатель задаёт формат запроса (алфавит, рекомендуемую длину), но не ограничивает |Q| сверху:
        // в режиме взаимной аутентификации Q = Q_C‖Q_S (см. эталонные векторы Table.OCRA).
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN04");
        string r = _ocra.Generate(Key, d, "12345"u8);
        Assert.That(r, Has.Length.EqualTo(6));
    }

    [Test]
    public void Generate_ParameterWithoutFlag_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "12345678"u8, counter: 1));
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "12345678"u8, passwordHash: PasswordHash));
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "12345678"u8, sessionId: new byte[8]));
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, d, "12345678"u8, timestamp: 1));
    }

    [Test]
    public void Generate_MissingParameterWithFlag_ThrowsArgumentException()
    {
        var withC = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:C-QN08");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, withC, "12345678"u8));
        var withP = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-PHBELT");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, withP, "12345678"u8));
        var withS = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S008");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, withS, "12345678"u8));
        var withT = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T1M");
        Assert.Throws<ArgumentException>(() => _ocra.Generate(Key, withT, "12345678"u8));
    }

    [Test]
    public void Generate_EmptyKey_ThrowsArgumentException()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        Assert.Throws<ArgumentException>(() =>
            _ocra.Generate(ReadOnlySpan<byte>.Empty, d, "12345678"u8));
    }

    [Test]
    public void Generate_SameInput_ReturnsSamePassword()
    {
        var d = OcraDescriptor.Create(DescriptorString);
        string r1 = _ocra.Generate(Key, d, "21157984"u8, 0xBE32971343FC9A4BUL,
            passwordHash: PasswordHash, sessionId: SessionId, timestamp: 24152759);
        string r2 = _ocra.Generate(Key, d, "21157984"u8, 0xBE32971343FC9A4BUL,
            passwordHash: PasswordHash, sessionId: SessionId, timestamp: 24152759);
        Assert.That(r1, Is.EqualTo(r2));
    }
}
