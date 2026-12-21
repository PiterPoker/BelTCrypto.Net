using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("AC-8, AC-12, AC-13: DER AlgorithmIdentifier и допустимые сочетания параметров")]
public class BignAlgorithmIdentifierCodecTests
{
    private const string BeltHashOid = "1.2.112.0.2.0.34.101.31.81";
    private IBignAlgorithmIdentifierCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignAsn1CodecFactory.CreateAlgorithmIdentifier();

    private static IEnumerable<TestCaseData> SupportedAlgorithms()
    {
        yield return new TestCaseData("1.2.112.0.2.0.34.101.45.11", true);
        yield return new TestCaseData("1.2.112.0.2.0.34.101.45.12", false);
        yield return new TestCaseData("1.2.112.0.2.0.34.101.45.41", false);
        yield return new TestCaseData("1.2.112.0.2.0.34.101.45.71", true);
        yield return new TestCaseData("1.2.112.0.2.0.34.101.45.72", false);
    }

    [Test, TestCaseSource(nameof(SupportedAlgorithms))]
    public void RoundTrip_HashAndNullAlgorithms_PreservesCanonicalDer(string oid, bool hash)
    {
        BignAlgorithmParameters parameters = hash
            ? BignAlgorithmParameters.FromHashOid(BeltHashOid)
            : BignAlgorithmParameters.Null;
        var value = new BignAlgorithmIdentifier(oid, parameters);

        byte[] der = _codec.Encode(value);
        BignAlgorithmIdentifier decoded = _codec.Decode(der);

        Assert.Multiple(() =>
        {
            Assert.That(decoded.AlgorithmOid, Is.EqualTo(oid));
            Assert.That(decoded.Parameters.Kind, Is.EqualTo(parameters.Kind));
            Assert.That(decoded.Parameters.HashOid, Is.EqualTo(parameters.HashOid));
            Assert.That(_codec.Encode(decoded), Is.EqualTo(der));
        });
    }

    [Test]
    public void RoundTrip_PublicKeyDomainParameters_PreservesNamedCurve()
    {
        BignDomainParameters domain = BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1");
        var value = new BignAlgorithmIdentifier(
            "1.2.112.0.2.0.34.101.45.2.1",
            BignAlgorithmParameters.FromDomainParameters(domain));

        byte[] der = _codec.Encode(value);
        BignAlgorithmIdentifier decoded = _codec.Decode(der);

        Assert.Multiple(() =>
        {
            Assert.That(decoded.Parameters.DomainParameters!.Kind, Is.EqualTo(BignDomainParameterKind.Named));
            Assert.That(decoded.Parameters.DomainParameters.NamedCurveOid, Is.EqualTo(domain.NamedCurveOid));
            Assert.That(_codec.Encode(decoded), Is.EqualTo(der));
        });
    }

    [Test]
    public void Encode_Hbelt_MatchesExactDer()
    {
        var value = new BignAlgorithmIdentifier("1.2.112.0.2.0.34.101.45.12", BignAlgorithmParameters.Null);
        Assert.That(_codec.Encode(value), Is.EqualTo(BignHex.ToBytes("30 0D 06 09 2A 70 00 02 00 22 65 2D 0C 05 00")));
    }

    [Test]
    public void Constructor_InvalidAlgorithmsAndParameterCombinations_ThrowsContractErrors()
    {
        Assert.That(() => new BignAlgorithmIdentifier(null!, BignAlgorithmParameters.Null),
            Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
        Assert.That(() => new BignAlgorithmIdentifier("1.2.3", BignAlgorithmParameters.Null),
            Throws.ArgumentException.With.Message.Contains("ASN-006"));
        Assert.That(() => new BignAlgorithmIdentifier("1.2.112.0.2.0.34.101.45.12", BignAlgorithmParameters.Absent),
            Throws.ArgumentException.With.Message.Contains("ASN-007"));
        Assert.That(() => new BignAlgorithmIdentifier("1.2.112.0.2.0.34.101.45.12",
                BignAlgorithmParameters.FromHashOid(BeltHashOid)),
            Throws.ArgumentException.With.Message.Contains("ASN-007"));
        Assert.That(() => BignAlgorithmParameters.FromHashOid(null!),
            Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
        Assert.That(() => _codec.Encode(null!),
            Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
    }

    [Test]
    public void Decode_MissingUnknownAndIncompatibleParameters_ThrowsContractErrors()
    {
        byte[] oid = BignHex.ToBytes("06 09 2A 70 00 02 00 22 65 2D 0C");
        byte[] missing = BignDer(0x30, oid);
        byte[] absentForHspec = BignDer(0x30, BignHex.ToBytes("06 09 2A 70 00 02 00 22 65 2D 0B"));
        byte[] unknown = BignDer(0x30, BignHex.ToBytes("06 01 2A 05 00"));
        byte[] wrong = BignDer(0x30, [.. oid, 0x06, 0x01, 0x2A]);

        Assert.That(() => _codec.Decode(missing), Throws.ArgumentException.With.Message.Contains("ASN-005"));
        Assert.That(() => _codec.Decode(absentForHspec), Throws.ArgumentException.With.Message.Contains("ASN-005"));
        Assert.That(() => _codec.Decode(unknown), Throws.ArgumentException.With.Message.Contains("ASN-006"));
        Assert.That(() => _codec.Decode(wrong), Throws.ArgumentException.With.Message.Contains("ASN-007"));
    }

    [Test]
    public void Decode_NonCanonicalTruncatedTrailingAndWrongTag_Rejected()
    {
        byte[] valid = BignHex.ToBytes("30 0D 06 09 2A 70 00 02 00 22 65 2D 0C 05 00");
        byte[][] invalid =
        [
            [],
            valid[..^1],
            [.. valid, 0],
            BignHex.ToBytes("30 81 0D 06 09 2A 70 00 02 00 22 65 2D 0C 05 00"),
            BignHex.ToBytes("30 80 06 09 2A 70 00 02 00 22 65 2D 0C 05 00 00 00"),
            BignHex.ToBytes("31 0D 06 09 2A 70 00 02 00 22 65 2D 0C 05 00"),
            BignHex.ToBytes("30 0E 06 09 2A 70 00 02 00 22 65 2D 0C 05 01 00"),
            [.. valid, 0x05, 0x00]
        ];
        foreach (byte[] der in invalid)
            Assert.That(() => _codec.Decode(der), Throws.ArgumentException, Convert.ToHexString(der));
    }

    private static byte[] BignDer(byte tag, params byte[][] content)
    {
        int length = content.Sum(x => x.Length);
        if (length >= 128)
            throw new ArgumentOutOfRangeException(nameof(content));
        byte[] result = new byte[2 + length];
        result[0] = tag;
        result[1] = (byte)length;
        int offset = 2;
        foreach (byte[] item in content)
        {
            item.CopyTo(result, offset);
            offset += item.Length;
        }
        return result;
    }
}
