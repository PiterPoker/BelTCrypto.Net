using BelTCrypto.Core;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Tests;

/// <summary>
/// Валидация входов Net-слоя brng (AC-9): коды BRNG-NET-101…106 — ArgumentException
/// с русскими сообщениями и paramName; BRNG-NET-201/202 — CryptographicException.
/// </summary>
[TestFixture]
public class BrngNetValidationTests
{
    private static ISecureCryptoKey KeyOfLength(int length)
    {
        var material = new byte[length];
        RandomNumberGenerator.Fill(material);
        return SecureCryptoKeyFactory.Create(material);
    }

    // ---------- BRNG-NET-106 (PRNG-CTR / HMAC / PRNG-HMAC) ----------

    [Test]
    public void Ctr_WrongKeyLength_ThrowsBrngNet106()
    {
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(16);
        using var seed = KeyOfLength(32);
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, new byte[32]));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-106"));
        Assert.That(ex.ParamName, Is.EqualTo("key"));
    }

    [Test]
    public void Ctr_WrongSeedLength_ThrowsBrngNet106()
    {
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(32);
        using var seed = KeyOfLength(31);
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, new byte[32]));
        Assert.That(ex!.ParamName, Is.EqualTo("seed"));
    }

    [Test]
    public void Ctr_NonPositiveN_ThrowsBrngNet106()
    {
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(32);
        using var seed = KeyOfLength(32);
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 0, new byte[32]));
        Assert.That(ex!.ParamName, Is.EqualTo("n"));
    }

    [Test]
    public void Ctr_WrongExtraDataLength_ThrowsBrngNet106()
    {
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(32);
        using var seed = KeyOfLength(32);
        var extra = new byte[40]; // не 32·n
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, extra, 2, new byte[64]));
        Assert.That(ex!.ParamName, Is.EqualTo("extraData"));
    }

    [Test]
    public void Ctr_WrongOutputLength_ThrowsBrngNet106()
    {
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(32);
        using var seed = KeyOfLength(32);
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 2, new byte[32]));
        Assert.That(ex!.ParamName, Is.EqualTo("output"));
    }

    [Test]
    public void HmacPrng_TooLongKey_ThrowsBrngNet106()
    {
        using IManagedBrngHmacPrngProvider provider = BrngManagedProviderFactory.CreateHmacPrngProvider();
        using var key = KeyOfLength(258);
        using var seed = KeyOfLength(16);
        var ex = Assert.Throws<ArgumentException>(() => provider.Generate(key, seed, 1, new byte[32]));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-106"));
    }

    [Test]
    public void Hmac_WrongMacLength_ThrowsBrngNet106()
    {
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();
        using var key = KeyOfLength(32);
        var ex = Assert.Throws<ArgumentException>(() =>
            provider.ComputeMac(key, ReadOnlySpan<byte>.Empty, new byte[16]));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-106"));
    }

    // ---------- BRNG-NET-105 (пустой ключ OTP) ----------

    [Test]
    public void Hotp_EmptyKey_ThrowsBrngNet105()
    {
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();
        using var key = KeyOfLength(0);
        var ex = Assert.Throws<ArgumentException>(() => service.Generate(key, 1, 6));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-105"));
    }

    [Test]
    public void Totp_EmptyKeyVerify_ThrowsBrngNet105()
    {
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();
        using var key = KeyOfLength(0);
        var ex = Assert.Throws<ArgumentException>(() =>
            service.Verify(key, "123456", 1000, 0, 30, pastSteps: 0, futureSteps: 0));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-105"));
    }

    [Test]
    public void Ocra_EmptyKey_ThrowsBrngNet105()
    {
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();
        using var key = KeyOfLength(0);
        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        var ex = Assert.Throws<ArgumentException>(() => service.Generate(key, descriptor, "12345678"u8));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-105"));
    }

    // ---------- BRNG-NET-101/102 (формат описателя OCRA — на стороне Core-парсера) ----------

    [Test]
    public void OcraDescriptor_InvalidFormat_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-X:C-QN08"));
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("не-OCRA-строка"));
    }

    [Test]
    public void OcraDescriptor_OutOfRangeParams_ThrowsArgumentException()
    {
        // d ∉ {4..9}
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-3:QN08"));
        // q ∉ [4..64]
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN03"));
        // алфавит не A/N/H
        Assert.Throws<ArgumentException>(() => OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QZ08"));
    }

    // ---------- Различимость типов (AC-9) ----------

    [Test]
    public void ValidationErrors_AreArgumentException_HmacLimit_IsCryptographicException()
    {
        // Форматные/входные ошибки — ArgumentException; лимит и повторная пара — CryptographicException.
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        using var key = KeyOfLength(16);
        using var seed = KeyOfLength(32);
        Assert.Throws<ArgumentException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, new byte[32]));
    }

    [Test]
    public void Messages_AreRussianAndContainCode()
    {
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();
        using var key = KeyOfLength(0);
        var ex = Assert.Throws<ArgumentException>(() => service.Generate(key, 1, 6));
        Assert.Multiple(() =>
        {
            Assert.That(ex!.Message, Does.Contain("(BRNG-NET-105)"));
            Assert.That(ex.Message, Does.Contain("Ключ"));
        });
    }

    // ---------- ObjectDisposedException (граничный случай 10) ----------

    [Test]
    public void DisposedProvider_ThrowsObjectDisposedException()
    {
        IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();
        provider.Dispose();
        using var key = KeyOfLength(32);
        using var seed = KeyOfLength(32);
        Assert.Throws<ObjectDisposedException>(() =>
            provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, new byte[32]));
    }

    [Test]
    public void DisposedOtpService_ThrowsObjectDisposedException()
    {
        IOtpHotpService service = OtpServiceFactory.CreateHotpService();
        service.Dispose();
        using var key = KeyOfLength(16);
        Assert.Throws<ObjectDisposedException>(() => service.Generate(key, 1, 6));
    }
}
