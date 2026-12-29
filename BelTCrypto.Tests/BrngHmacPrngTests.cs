using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
internal class BrngHmacPrngTests
{
    private IBrngHmacPrng _prng;

    [SetUp]
    public void Setup() => _prng = BrngHmacPrngFactory.Create();

    private static byte[] Hex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private const string Key = "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6";
    private const string Seed = "BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF8CA58450BF66D2E88A";

    private static byte[] ExpectedY() => Hex(
        "AF907A0E470A3A1B268ECCCCC0B90F239FE94A2DC6E014179FC789CB3C3887E4" +
        "695C6B96B84948F8D76924E22260859DB9B5FE757BEDA2E17103EE44655A9FEF" +
        "648077CCC5002E0561C6EF512C513B8C24B4F3A157221CFBC1597E969778C1E4");

    [Test]
    public void HmacPrng_TablePRNG_HMAC_StandardVector()
    {
        var y = new byte[96];
        _prng.Generate(Hex(Key), Hex(Seed), 3, y);
        Assert.That(y, Is.EqualTo(ExpectedY()), "Вектор Table.PRNG-HMAC не совпал.");
    }

    [Test]
    public void HmacPrng_N1_FirstWordMatchesFirstWordOfN3()
    {
        // AC-9: первое слово генерации n=1 совпадает с первым словом n=3
        var y3 = new byte[96];
        _prng.Generate(Hex(Key), Hex(Seed), 3, y3);
        var y1 = new byte[32];
        _prng.Generate(Hex(Key), Hex(Seed), 1, y1);
        Assert.That(y1, Is.EqualTo(y3[..32]));
    }

    [Test]
    public void HmacPrng_Determinism_SameInputsSameOutput()
    {
        var y1 = new byte[96];
        var y2 = new byte[96];
        _prng.Generate(Hex(Key), Hex(Seed), 3, y1);
        _prng.Generate(Hex(Key), Hex(Seed), 3, y2);
        Assert.That(y1, Is.EqualTo(y2));
    }

    [Test]
    public void HmacPrng_BoundaryKeyAndSeedLengths_NoThrow(
        [Values(0, 1, 31, 32, 33, 127, 257)] int length)
    {
        var key = new byte[length];
        var seed = new byte[length];
        Array.Fill(key, (byte)0x5A);
        Array.Fill(seed, (byte)0xA5);
        var y = new byte[64];
        Assert.DoesNotThrow(() => _prng.Generate(key, seed, 2, y));
        Assert.That(y, Is.Not.EqualTo(new byte[64]));
    }

    [Test]
    public void HmacPrng_ZeroN_ThrowsArgumentOutOfRangeException()
    {
        // BRNG-002
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _prng.Generate(Hex(Key), Hex(Seed), 0, Array.Empty<byte>()));
    }

    [Test]
    public void HmacPrng_WrongOutputLength_ThrowsArgumentException()
    {
        // BRNG-004
        Assert.Throws<ArgumentException>(() =>
            _prng.Generate(Hex(Key), Hex(Seed), 1, new byte[31]));
        Assert.Throws<ArgumentException>(() =>
            _prng.Generate(Hex(Key), Hex(Seed), 2, new byte[96]));
    }
}
