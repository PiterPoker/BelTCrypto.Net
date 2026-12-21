using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("AC-11, AC-12: OCTET STRING токена bign-keytransport и строгий DER")]
public class BignKeyTokenCodecTests
{
    private IBignKeyTokenCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignAsn1CodecFactory.CreateKeyToken();

    [Test]
    [TestCase(32)]
    [TestCase(40)]
    [TestCase(48)]
    [TestCase(64)]
    [TestCase(128)]
    public void RoundTrip_ValidLengths_ReturnsIndependentToken(int length)
    {
        byte[] token = Enumerable.Range(0, length).Select(i => (byte)(255 - i)).ToArray();
        byte[] der = _codec.Encode(token);
        byte[] decoded = _codec.Decode(der);

        Assert.Multiple(() =>
        {
            Assert.That(der[0], Is.EqualTo(0x04));
            Assert.That(decoded, Is.EqualTo(token));
            Assert.That(decoded, Is.Not.SameAs(token));
            if (length >= 128)
                Assert.That(der[1..3], Is.EqualTo(new byte[] { 0x81, 0x80 }));
        });
    }

    [Test]
    public void ExactDer_MatchesOctetString()
    {
        byte[] token = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] expected = [0x04, 0x20, .. token];
        Assert.That(_codec.Encode(token), Is.EqualTo(expected));
    }

    [Test]
    public void EncodeDecode_InvalidTokenLengths_ThrowAsn014()
    {
        foreach (int length in new[] { 0, 1, 24, 31, 33, 39 })
        {
            Assert.That(() => _codec.Encode(new byte[length]),
                Throws.ArgumentException.With.Message.Contains("ASN-014"));
            byte[] der = [0x04, (byte)length, .. new byte[length]];
            Assert.That(() => _codec.Decode(der),
                Throws.ArgumentException.With.Message.Contains("ASN-014"));
        }
    }

    [Test]
    public void Decode_StrictDer_Rejected()
    {
        byte[] valid = _codec.Encode(new byte[32]);
        byte[][] invalid =
        [
            [], [0x04], valid[..^1], [.. valid, 0], [0x03, 0x21, 0x00, .. new byte[32]],
            [0x04, 0x81, 0x20, .. new byte[32]],
            [0x04, 0x80, .. new byte[32], 0x00, 0x00],
            [0x24, 0x22, 0x04, 0x20, .. new byte[32]]
        ];
        foreach (byte[] der in invalid)
            Assert.That(() => _codec.Decode(der), Throws.ArgumentException, Convert.ToHexString(der));
    }
}
