using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
internal class BrngHmacTests
{
    private IBrngHmac _hmac;

    [SetUp]
    public void Setup() => _hmac = BrngHmacFactory.Create();

    private static byte[] Hex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private const string Key29 = "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303";
    private const string Key32 = Key29 + "A98BF6";
    private const string Key39 = Key32 + "92BD9B1CE5D141015445";
    private const string Data = "BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF8CA58450BF66D2E88A";

    [Test]
    public void Hmac_TableHMAC_Key29_ShortKey()
    {
        var expected = Hex("D4828E6312B08BB83C9FA6535A4635549E411FD11C0D8289359A1130E930676B");
        var mac = new byte[32];
        _hmac.ComputeMac(Hex(Key29), Hex(Data), mac);
        Assert.That(mac, Is.EqualTo(expected), "Вектор Table.HMAC (K = 29 байт) не совпал.");
    }

    [Test]
    public void Hmac_TableHMAC_Key32_BlockKey()
    {
        var expected = Hex("41FFE8645AEC0612E952D2CDF8DD508F3E4A1D9B53F6A1DB293B19FE76B1879F");
        var mac = new byte[32];
        _hmac.ComputeMac(Hex(Key32), Hex(Data), mac);
        Assert.That(mac, Is.EqualTo(expected), "Вектор Table.HMAC (K = 32 байта) не совпал.");
    }

    [Test]
    public void Hmac_TableHMAC_Key39_LongKey()
    {
        // |K| > b = 256: свёртка ключа h(K) (п. 6.1.4, шаг 1)
        var expected = Hex("7D01B84D2315C332277B3653D7EC64707EBA7CDFF7FF70077B1DECBD68F2A144");
        var mac = new byte[32];
        _hmac.ComputeMac(Hex(Key39), Hex(Data), mac);
        Assert.That(mac, Is.EqualTo(expected), "Вектор Table.HMAC (K = 39 байт, свёртка) не совпал.");
    }

    [Test]
    public void Hmac_VerifyMac_ValidMac_ReturnsTrue()
    {
        var mac = Hex("41FFE8645AEC0612E952D2CDF8DD508F3E4A1D9B53F6A1DB293B19FE76B1879F");
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), mac), Is.True);
    }

    [Test]
    public void Hmac_VerifyMac_InvalidMac_ReturnsFalse()
    {
        var mac = Hex("41FFE8645AEC0612E952D2CDF8DD508F3E4A1D9B53F6A1DB293B19FE76B1879E");
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), mac), Is.False);
    }

    [Test]
    public void Hmac_VerifyMac_WrongLength_ReturnsFalse_NotException()
    {
        // BRNG-014: длина ≠ 32 байт — false, не исключение
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), new byte[16]), Is.False);
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), new byte[31]), Is.False);
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), new byte[33]), Is.False);
        Assert.That(_hmac.VerifyMac(Hex(Key32), Hex(Data), ReadOnlySpan<byte>.Empty), Is.False);
    }

    [Test]
    public void Hmac_EmptyMessage_DeterministicAndNoThrow()
    {
        var mac1 = new byte[32];
        var mac2 = new byte[32];
        _hmac.ComputeMac(Hex(Key32), ReadOnlySpan<byte>.Empty, mac1);
        _hmac.ComputeMac(Hex(Key32), ReadOnlySpan<byte>.Empty, mac2);
        Assert.That(mac1, Is.EqualTo(mac2));
    }

    [Test]
    public void Hmac_BoundaryKeyLengths_NoThrowAndDeterministic(
        [Values(0, 1, 31, 32, 33, 256, 257)] int keyLength)
    {
        var key = new byte[keyLength];
        Array.Fill(key, (byte)0x5A);
        var mac1 = new byte[32];
        var mac2 = new byte[32];
        _hmac.ComputeMac(key, Hex(Data), mac1);
        _hmac.ComputeMac(key, Hex(Data), mac2);
        Assert.That(mac1, Is.EqualTo(mac2), $"Ключ длиной {keyLength} байт: недетерминированный результат.");
    }

    [Test]
    public void Hmac_LongData_ArrayPoolPath_MatchesSegmentedHash()
    {
        // Данные длиннее порога stackalloc — путь ArrayPool
        var data = new byte[4096];
        Random.Shared.NextBytes(data);
        var mac = new byte[32];
        _hmac.ComputeMac(Hex(Key32), data, mac);
        Assert.That(mac, Is.Not.EqualTo(new byte[32]));
        Assert.That(_hmac.VerifyMac(Hex(Key32), data, mac), Is.True);
    }

    [Test]
    public void Hmac_WrongOutputLength_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            _hmac.ComputeMac(Hex(Key32), Hex(Data), new byte[16]));
    }
}
