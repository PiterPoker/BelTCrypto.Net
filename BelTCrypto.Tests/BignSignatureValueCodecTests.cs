using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("AC-11, AC-12: Signature, SignatureValue и IdSignatureValue всех длин")]
public class BignSignatureValueCodecTests
{
    private IBignSignatureValueCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignAsn1CodecFactory.CreateSignatureValue();

    [Test]
    [TestCase(48)]
    [TestCase(72)]
    [TestCase(96)]
    public void OrdinarySignature_BitAndOctetString_RoundTrips(int length)
    {
        byte[] signature = Bytes(length);
        byte[] bitString = _codec.EncodeSignature(signature);
        byte[] octetString = _codec.EncodeSignatureValue(signature);

        Assert.Multiple(() =>
        {
            Assert.That(bitString[0], Is.EqualTo(0x03));
            Assert.That(bitString[2], Is.EqualTo(0), "unused bits = 0");
            Assert.That(_codec.DecodeSignature(bitString), Is.EqualTo(signature));
            Assert.That(octetString[0], Is.EqualTo(0x04));
            Assert.That(_codec.DecodeSignatureValue(octetString), Is.EqualTo(signature));
            Assert.That(_codec.DecodeSignature(bitString), Is.Not.SameAs(signature));
        });
    }

    [Test]
    [TestCase(112)]
    [TestCase(168)]
    [TestCase(224)]
    public void IdSignatureValue_AllSizes_RoundTrips(int length)
    {
        byte[] signature = Bytes(length);
        byte[] der = _codec.EncodeIdSignatureValue(signature);
        Assert.Multiple(() =>
        {
            Assert.That(der[0], Is.EqualTo(0x04));
            Assert.That(_codec.DecodeIdSignatureValue(der), Is.EqualTo(signature));
        });
    }

    [Test]
    public void ExactDer_UsesCanonicalLengthAndZeroUnusedBits()
    {
        byte[] signature = new byte[48];
        Assert.That(_codec.EncodeSignature(signature), Is.EqualTo(
            BignHex.ToBytes("03 31 00 " + string.Join(' ', Enumerable.Repeat("00", 48)))));
        Assert.That(_codec.EncodeSignatureValue(signature), Is.EqualTo(
            BignHex.ToBytes("04 30 " + string.Join(' ', Enumerable.Repeat("00", 48)))));
    }

    [Test]
    public void Encode_InvalidLengths_ThrowsAsn013()
    {
        foreach (int length in new[] { 0, 47, 49, 97, 111, 113, 225 })
        {
            byte[] value = new byte[length];
            Assert.That(() => _codec.EncodeSignature(value), Throws.ArgumentException.With.Message.Contains("ASN-013"));
            Assert.That(() => _codec.EncodeSignatureValue(value), Throws.ArgumentException.With.Message.Contains("ASN-013"));
            Assert.That(() => _codec.EncodeIdSignatureValue(value), Throws.ArgumentException.With.Message.Contains("ASN-013"));
        }
    }

    [Test]
    public void Decode_InvalidLengthTagBitStringAndTrailing_Rejected()
    {
        byte[] valid = _codec.EncodeSignature(new byte[48]);
        byte[] unusedBits = (byte[])valid.Clone();
        unusedBits[2] = 1;
        byte[] emptyBitString = [0x03, 0x00];
        byte[] constructed = [0x23, 0x03, 0x03, 0x01, 0x00];
        byte[][] invalid = [[], valid[..^1], [.. valid, 0], unusedBits, emptyBitString, constructed, [0x04, 0x00]];
        foreach (byte[] der in invalid)
            Assert.That(() => _codec.DecodeSignature(der), Throws.ArgumentException, Convert.ToHexString(der));

        byte[] nonCanonical = [0x04, 0x81, 0x30, .. new byte[48]];
        Assert.That(() => _codec.DecodeSignatureValue(nonCanonical), Throws.ArgumentException.With.Message.Contains("ASN-004"));
        Assert.That(() => _codec.DecodeSignatureValue(valid), Throws.ArgumentException.With.Message.Contains("ASN-003"));
    }

    private static byte[] Bytes(int length) => Enumerable.Range(0, length).Select(i => (byte)(i * 17 + 3)).ToArray();
}
