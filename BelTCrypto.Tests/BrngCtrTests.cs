using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
internal class BrngCtrTests
{
    private IBrngCtr _ctr;

    [SetUp]
    public void Setup() => _ctr = BrngCtrFactory.Create();

    private static byte[] Hex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private const string Key = "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6";
    private const string Seed = "BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF8CA58450BF66D2E88A";

    private static byte[] ExtraData() => Hex(
        "B194BAC80A08F53B366D008E584A5DE48504FA9D1BB6C7AC252E72C202FDCE0D" +
        "5BE3D61217B96181FE6786AD716B890B5CB0C0FF33C356B835C405AED8E07F99" +
        "E12BDC1AE28257EC703FCCF095EE8DF1C1AB76389FE678CAF7C6F860D5BB9C4F");

    private static byte[] ExpectedY() => Hex(
        "1F66B5B84B7339674533F0329C74F21834281FED0732429E0C79235FC273E269" +
        "4C0E74B2CD5811AD21F23DE7E0FA742C3ED6EC483C461CE15C33A77AA308B7D2" +
        "0F51D91347617C20BD4AB07AEF4F26A1AD1362A8F9A3D42FBE1B8E6F1C88AAD5");

    [Test]
    public void Ctr_TablePRNG_CTR1_StandardVector()
    {
        var y = new byte[96];
        _ctr.Generate(Hex(Key), Hex(Seed), ExtraData(), 3, y);
        Assert.That(y, Is.EqualTo(ExpectedY()), "Вектор Table.PRNG-CTR1 не совпал.");
    }

    [Test]
    public void Ctr_DefaultExtraData_EqualsExplicitZeroExtraData()
    {
        // По умолчанию Xᵢ = 0³² (п. 6.2.2) — пустой extraData эквивалентен явным нулям
        var withDefault = new byte[64];
        var withZeros = new byte[64];
        var zeroExtra = new byte[64];
        _ctr.Generate(Hex(Key), Hex(Seed), ReadOnlySpan<byte>.Empty, 2, withDefault);
        _ctr.Generate(Hex(Key), Hex(Seed), zeroExtra, 2, withZeros);
        Assert.That(withDefault, Is.EqualTo(withZeros));
    }

    [Test]
    public void Ctr_N1_FirstWordMatchesFirstWordOfN3()
    {
        // AC-9: генерация за один вызов согласована между вызовами
        var y3 = new byte[96];
        _ctr.Generate(Hex(Key), Hex(Seed), ExtraData(), 3, y3);
        var y1 = new byte[32];
        _ctr.Generate(Hex(Key), Hex(Seed), ExtraData()[..32], 1, y1);
        Assert.That(y1, Is.EqualTo(y3[..32]));
    }

    [Test]
    public void Ctr_Determinism_SameInputsSameOutput()
    {
        var y1 = new byte[96];
        var y2 = new byte[96];
        _ctr.Generate(Hex(Key), Hex(Seed), ExtraData(), 3, y1);
        _ctr.Generate(Hex(Key), Hex(Seed), ExtraData(), 3, y2);
        Assert.That(y1, Is.EqualTo(y2));
    }

    [Test]
    public void Ctr_CounterOverflow_WrapsModulo2Pow256()
    {
        // Переполнение s по модулю 2²⁵⁶ — перенос сбрасывается, исключений нет
        var seed = new byte[32];
        Array.Fill(seed, (byte)0xFF);
        var y = new byte[64];
        Assert.DoesNotThrow(() => _ctr.Generate(Hex(Key), seed, ReadOnlySpan<byte>.Empty, 2, y));
        Assert.That(y, Is.Not.EqualTo(new byte[64]));
    }

    [Test]
    public void Ctr_WrongKeyLength_ThrowsArgumentException()
    {
        // BRNG-001
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(new byte[16], Hex(Seed), ReadOnlySpan<byte>.Empty, 1, new byte[32]));
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(new byte[33], Hex(Seed), ReadOnlySpan<byte>.Empty, 1, new byte[32]));
    }

    [Test]
    public void Ctr_WrongSeedLength_ThrowsArgumentException()
    {
        // BRNG-001
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), new byte[16], ReadOnlySpan<byte>.Empty, 1, new byte[32]));
    }

    [Test]
    public void Ctr_ZeroN_ThrowsArgumentOutOfRangeException()
    {
        // BRNG-002
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), ReadOnlySpan<byte>.Empty, 0, Array.Empty<byte>()));
    }

    [Test]
    public void Ctr_WrongExtraDataLength_ThrowsArgumentException()
    {
        // BRNG-003
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), new byte[31], 1, new byte[32]));
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), new byte[33], 1, new byte[32]));
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), new byte[64], 3, new byte[96]));
    }

    [Test]
    public void Ctr_WrongOutputLength_ThrowsArgumentException()
    {
        // BRNG-004
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), ReadOnlySpan<byte>.Empty, 1, new byte[31]));
        Assert.Throws<ArgumentException>(() =>
            _ctr.Generate(Hex(Key), Hex(Seed), ReadOnlySpan<byte>.Empty, 2, new byte[96]));
    }
}
