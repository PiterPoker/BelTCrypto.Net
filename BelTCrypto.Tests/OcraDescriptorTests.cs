using BelTCrypto.Core;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты парсинга и валидации описателя D алгоритма OCRA (СТБ 34.101.47-2017, Приложение А, otp-ocra).
/// </summary>
[TestFixture]
public class OcraDescriptorTests
{
    [Test]
    public void Create_FullDescriptor_ParsesAllFields()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-8:C-QN08-PHBELT-S064-T1M");
        Assert.Multiple(() =>
        {
            Assert.That(d.Raw, Is.EqualTo("OCRA-1:HOTP-HBELT-8:C-QN08-PHBELT-S064-T1M"));
            Assert.That(d.Digits, Is.EqualTo(8));
            Assert.That(d.HasCounter, Is.True);
            Assert.That(d.HasPasswordHash, Is.True);
            Assert.That(d.HasSessionId, Is.True);
            Assert.That(d.HasTimestamp, Is.True);
            Assert.That(d.ChallengeAlphabet, Is.EqualTo('N'));
            Assert.That(d.ChallengeMaxLength, Is.EqualTo(8));
            Assert.That(d.PasswordHashName, Is.EqualTo("HBELT"));
            Assert.That(d.SessionIdLength, Is.EqualTo(64));
            Assert.That(d.TimeStepUnits, Is.EqualTo('M'));
            Assert.That(d.TimeStepValue, Is.EqualTo(1));
        });
    }

    [Test]
    public void Create_MinimalDescriptor_HasNoOptionalFlags()
    {
        var d = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-4:QA64");
        Assert.Multiple(() =>
        {
            Assert.That(d.Digits, Is.EqualTo(4));
            Assert.That(d.HasCounter, Is.False);
            Assert.That(d.HasPasswordHash, Is.False);
            Assert.That(d.HasSessionId, Is.False);
            Assert.That(d.HasTimestamp, Is.False);
            Assert.That(d.ChallengeAlphabet, Is.EqualTo('A'));
            Assert.That(d.ChallengeMaxLength, Is.EqualTo(64));
            Assert.That(d.PasswordHashName, Is.Null);
            Assert.That(d.SessionIdLength, Is.EqualTo(0));
            Assert.That(d.TimeStepUnits, Is.EqualTo('\0'));
            Assert.That(d.TimeStepValue, Is.EqualTo(0));
        });
    }

    [Test]
    public void Create_AllDigitsAndBoundaries_Accepted()
    {
        foreach (int digit in new[] { 4, 5, 6, 7, 8, 9 })
            Assert.That(OcraDescriptor.Create($"OCRA-1:HOTP-HBELT-{digit}:QN04").Digits, Is.EqualTo(digit));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QA04").ChallengeMaxLength, Is.EqualTo(4));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QH64").ChallengeMaxLength, Is.EqualTo(64));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S001").SessionIdLength, Is.EqualTo(1));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S512").SessionIdLength, Is.EqualTo(512));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T59S").TimeStepValue, Is.EqualTo(59));
        Assert.That(OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T48H").TimeStepValue, Is.EqualTo(48));
    }

    [Test]
    public void Create_NullOrEmpty_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => OcraDescriptor.Create(null!));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create(string.Empty));
    }

    [Test]
    public void Create_WrongPrefix_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-2:HOTP-HBELT-6:QN08"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("HOTP-HBELT-6:QN08"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:TOTP-HBELT-6:QN08"));
    }

    [Test]
    public void Create_UnknownHashName_ThrowsArgumentException()
    {
        // BRNG-012: поддерживается только «HBELT».
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-SHA256-6:QN08"));
    }

    [Test]
    public void Create_InvalidDigits_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-3:QN08"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-0:QN08"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-64:QN08"));
    }

    [Test]
    public void Create_InvalidAlphabet_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QX08"));
    }

    [Test]
    public void Create_InvalidChallengeLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN03"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN65"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN8"));
    }

    [Test]
    public void Create_InvalidPasswordHashName_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-PSHA256"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-P"));
    }

    [Test]
    public void Create_InvalidSessionLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S000"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S513"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S64"));
    }

    [Test]
    public void Create_InvalidTimeStep_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T0M"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T60M"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T49H"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T1D"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-TM"));
    }

    [Test]
    public void Create_DuplicateOptionalParts_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-PHBELT-PSHA1"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-S064-S001"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08-T1M-T2M"));
    }

    [Test]
    public void Create_MissingChallengePart_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:C"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:C-S064"));
    }
}
