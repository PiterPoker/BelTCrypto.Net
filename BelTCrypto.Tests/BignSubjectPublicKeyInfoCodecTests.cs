using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("AC-10, AC-15: SubjectPublicKeyInfo, согласованность длин и bign-valpubkey")]
public class BignSubjectPublicKeyInfoCodecTests
{
    private IBignSubjectPublicKeyInfoCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignAsn1CodecFactory.CreateSubjectPublicKeyInfo();

    private static IEnumerable<TestCaseData> Curves()
    {
        yield return new TestCaseData(BignNamedCurve.Curve256V1, "1.2.112.0.2.0.34.101.45.3.1", 64);
        yield return new TestCaseData(BignNamedCurve.Curve384V1, "1.2.112.0.2.0.34.101.45.3.2", 96);
        yield return new TestCaseData(BignNamedCurve.Curve512V1, "1.2.112.0.2.0.34.101.45.3.3", 128);
    }

    [Test, TestCaseSource(nameof(Curves))]
    public void RoundTrip_NamedAndSpecifiedBasePoint_AllCurves(BignNamedCurve curve, string oid, int keyLength)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        byte[] publicKey = BasePoint(parameters);

        foreach (BignDomainParameters domain in new[]
                 {
                     BignDomainParameters.Named(oid),
                     BignDomainParameters.Specified(parameters)
                 })
        {
            var value = new BignSubjectPublicKeyInfo(domain, publicKey);
            byte[] der = _codec.Encode(value);
            BignSubjectPublicKeyInfo decoded = _codec.Decode(der);

            Assert.Multiple(() =>
            {
                Assert.That(decoded.PublicKey, Is.EqualTo(publicKey));
                Assert.That(decoded.Parameters.Kind, Is.EqualTo(domain.Kind));
                Assert.That(_codec.Encode(decoded), Is.EqualTo(der));
                Assert.That(der[^1], Is.EqualTo(publicKey[^1]));
                Assert.That(publicKey, Has.Length.EqualTo(keyLength));
            });
        }
    }

    [Test]
    [TestCase(64)]
    [TestCase(96)]
    [TestCase(128)]
    public void RoundTrip_Implicit_AllowsAllSizesWithoutMathValidation(int length)
    {
        byte[] key = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        byte[] der = _codec.Encode(new BignSubjectPublicKeyInfo(BignDomainParameters.Implicit, key));
        BignSubjectPublicKeyInfo decoded = _codec.Decode(der);
        Assert.That(decoded.PublicKey, Is.EqualTo(key));
    }

    [Test]
    public void Decode_TamperedKnownCurvePoint_ThrowsAsn015()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] key = BasePoint(parameters);
        key[0] = 1;
        byte[] der = _codec.Encode(new BignSubjectPublicKeyInfo(BignDomainParameters.Specified(parameters), key));

        Assert.That(() => _codec.Decode(der), Throws.ArgumentException.With.Message.Contains("ASN-015"));
    }

    [Test]
    public void Model_DefensiveCopiesAndValidatesLengths()
    {
        BignDomainParameters domain = BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1");
        byte[] input = new byte[64];
        var value = new BignSubjectPublicKeyInfo(domain, input);
        input[0] = 1;
        byte[] first = value.PublicKey;
        first[1] = 1;

        Assert.Multiple(() =>
        {
            Assert.That(value.PublicKey, Is.EqualTo(new byte[64]));
            Assert.That(value.PublicKey, Is.Not.SameAs(first));
            Assert.That(() => new BignSubjectPublicKeyInfo(domain, new byte[96]),
                Throws.ArgumentException.With.Message.Contains("ASN-013"));
            Assert.That(() => new BignSubjectPublicKeyInfo(BignDomainParameters.Implicit, new byte[65]),
                Throws.ArgumentException.With.Message.Contains("ASN-013"));
            Assert.That(() => _codec.Encode(null!),
                Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
        });
    }

    [Test]
    public void Decode_StrictDerAndUnexpectedAlgorithm_Rejected()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] valid = _codec.Encode(new BignSubjectPublicKeyInfo(
            BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1"), BasePoint(parameters)));
        byte[] unusedBits = (byte[])valid.Clone();
        unusedBits[^65] = 1;
        byte[][] invalid = [[], valid[..^1], [.. valid, 0], unusedBits];
        foreach (byte[] der in invalid)
            Assert.That(() => _codec.Decode(der), Throws.ArgumentException, Convert.ToHexString(der));

        Assert.That(() => _codec.Decode(new byte[] { 0x04, 0x00 }), Throws.ArgumentException.With.Message.Contains("ASN-003"));
    }

    private static byte[] BasePoint(BignCurveParameters parameters)
    {
        byte[] result = new byte[2 * parameters.OperandBytes];
        parameters.Gy.CopyTo(result.AsSpan(parameters.OperandBytes));
        return result;
    }
}
