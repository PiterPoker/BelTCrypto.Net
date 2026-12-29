using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Паритет Net-провайдеров brng с прямыми вызовами Core на фиксированных входах (AC-6).
/// </summary>
[TestFixture]
public class ManagedBrngProvidersIntegrationTests
{
    private const string KeyHex = "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6";
    private const string SeedHex = "BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF8CA58450BF66D2E88A";

    private static byte[] KeyBytes() => Convert.FromHexString(KeyHex);
    private static byte[] SeedBytes() => Convert.FromHexString(SeedHex);

    [Test]
    public void CtrProvider_Generate_MatchesCoreBitwise()
    {
        IBrngCtr core = BrngCtrFactory.Create();
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();

        var extraData = new byte[96];
        Random.Shared.NextBytes(extraData);

        var expected = new byte[96];
        core.Generate(KeyBytes(), SeedBytes(), extraData, 3, expected);

        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using var seed = SecureCryptoKeyFactory.Create(SeedBytes());
        var actual = new byte[96];
        provider.Generate(key, seed, extraData, 3, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void CtrProvider_EmptyExtraData_MatchesCoreBitwise()
    {
        IBrngCtr core = BrngCtrFactory.Create();
        using IManagedBrngCtrProvider provider = BrngManagedProviderFactory.CreateCtrProvider();

        var expected = new byte[64];
        core.Generate(KeyBytes(), SeedBytes(), ReadOnlySpan<byte>.Empty, 2, expected);

        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using var seed = SecureCryptoKeyFactory.Create(SeedBytes());
        var actual = new byte[64];
        provider.Generate(key, seed, ReadOnlySpan<byte>.Empty, 2, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void HmacPrngProvider_Generate_MatchesCoreBitwise()
    {
        IBrngHmacPrng core = BrngHmacPrngFactory.Create();
        using IManagedBrngHmacPrngProvider provider = BrngManagedProviderFactory.CreateHmacPrngProvider();

        byte[] keyBytes = [1, 2, 3, 4, 5];
        byte[] seedBytes = [0xAA, 0xBB, 0xCC];

        var expected = new byte[64];
        core.Generate(keyBytes, seedBytes, 2, expected);

        using var key = SecureCryptoKeyFactory.Create(keyBytes);
        using var seed = SecureCryptoKeyFactory.Create(seedBytes);
        var actual = new byte[64];
        provider.Generate(key, seed, 2, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void HmacPrngProvider_EmptyKeyAndSeed_MatchesCoreBitwise()
    {
        IBrngHmacPrng core = BrngHmacPrngFactory.Create();
        using IManagedBrngHmacPrngProvider provider = BrngManagedProviderFactory.CreateHmacPrngProvider();

        var expected = new byte[32];
        core.Generate(ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, 1, expected);

        using var key = SecureCryptoKeyFactory.Create(ReadOnlySpan<byte>.Empty);
        using var seed = SecureCryptoKeyFactory.Create(ReadOnlySpan<byte>.Empty);
        var actual = new byte[32];
        provider.Generate(key, seed, 1, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void HmacProvider_ComputeMac_MatchesCoreBitwise()
    {
        IBrngHmac core = BrngHmacFactory.Create();
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();

        byte[] data = "Сообщение для имитовставки"u8.ToArray();
        byte[] keyBytes = KeyBytes();

        var expected = new byte[32];
        core.ComputeMac(keyBytes, data, expected);

        using var key = SecureCryptoKeyFactory.Create(keyBytes);
        var actual = new byte[32];
        provider.ComputeMac(key, data, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void HmacProvider_VerifyMac_ValidMacReturnsTrue_InvalidReturnsFalse()
    {
        IBrngHmac core = BrngHmacFactory.Create();
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();

        byte[] data = "Тестовое сообщение"u8.ToArray();
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());

        var mac = new byte[32];
        core.ComputeMac(KeyBytes(), data, mac);

        Assert.Multiple(() =>
        {
            Assert.That(provider.VerifyMac(key, data, mac), Is.True);
            mac[0] ^= 0x01;
            Assert.That(provider.VerifyMac(key, data, mac), Is.False);
            Assert.That(provider.VerifyMac(key, data, new byte[16]), Is.False);
        });
    }
}
