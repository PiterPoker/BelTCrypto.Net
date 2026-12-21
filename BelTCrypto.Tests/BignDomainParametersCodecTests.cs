using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("AC-9, AC-12: specified/named/implicit DomainParameters и положительные DER INTEGER")]
public class BignDomainParametersCodecTests
{
    private IBignDomainParametersCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignAsn1CodecFactory.CreateDomainParameters();

    private static IEnumerable<TestCaseData> NamedCurves()
    {
        yield return new TestCaseData(BignNamedCurve.Curve256V1, "1.2.112.0.2.0.34.101.45.3.1", "06 0A 2A 70 00 02 00 22 65 2D 03 01");
        yield return new TestCaseData(BignNamedCurve.Curve384V1, "1.2.112.0.2.0.34.101.45.3.2", "06 0A 2A 70 00 02 00 22 65 2D 03 02");
        yield return new TestCaseData(BignNamedCurve.Curve512V1, "1.2.112.0.2.0.34.101.45.3.3", "06 0A 2A 70 00 02 00 22 65 2D 03 03");
    }

    [Test, TestCaseSource(nameof(NamedCurves))]
    public void Named_AllCurves_MatchesOidAndRoundTrips(BignNamedCurve _, string oid, string derHex)
    {
        byte[] expected = BignHex.ToBytes(derHex);
        byte[] encoded = _codec.Encode(BignDomainParameters.Named(oid));
        BignDomainParameters decoded = _codec.Decode(expected);

        Assert.Multiple(() =>
        {
            Assert.That(encoded, Is.EqualTo(expected));
            Assert.That(decoded.Kind, Is.EqualTo(BignDomainParameterKind.Named));
            Assert.That(decoded.NamedCurveOid, Is.EqualTo(oid));
        });
    }

    [Test]
    public void Implicit_MatchesNull() => Assert.Multiple(() =>
    {
        Assert.That(_codec.Encode(BignDomainParameters.Implicit), Is.EqualTo(new byte[] { 0x05, 0x00 }));
        Assert.That(_codec.Decode(new byte[] { 0x05, 0x00 }).Kind, Is.EqualTo(BignDomainParameterKind.Implicit));
    });

    [Test]
    [TestCase(BignNamedCurve.Curve256V1)]
    [TestCase(BignNamedCurve.Curve384V1)]
    [TestCase(BignNamedCurve.Curve512V1)]
    public void Specified_AllCurves_RoundTripsFieldsAndRestoresZeroGx(BignNamedCurve curve)
    {
        BignCurveParameters source = BignCurveParametersFactory.Get(curve);
        byte[] der = _codec.Encode(BignDomainParameters.Specified(source));
        BignCurveParameters decoded = _codec.Decode(der).Parameters!;

        Assert.Multiple(() =>
        {
            AssertParametersEqual(source, decoded, ignoreGx: true);
            Assert.That(decoded.Gx.ToArray(), Is.EqualTo(new byte[source.OperandBytes]));
            Assert.That(decoded.Cofactor, Is.EqualTo(1));
            Assert.That(der.TakeLast(3), Is.Not.EqualTo(new byte[] { 0x02, 0x01, 0x01 }), "cofactor=1 опущен");
            Assert.That(_codec.Encode(BignDomainParameters.Specified(decoded)), Is.EqualTo(der));
            Assert.That(der[0], Is.EqualTo(0x30));
            Assert.That(der[1], Is.GreaterThanOrEqualTo(0x81), "явные параметры используют каноническую длинную длину");
        });
    }

    [Test]
    public void Specified_IntegerConversion_PositiveMinimalBigEndianAndZeroPadding()
    {
        BignCurveParameters source = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] p = source.P.ToArray();
        p[^1] = 0x80;
        byte[] q = new byte[32];
        q[0] = 1;
        BignCurveParameters custom = WithParameters(source, p: p, q: q, cofactor: 2);

        byte[] der = _codec.Encode(BignDomainParameters.Specified(custom));
        byte[] expectedP = [0x02, 0x21, 0x00, 0x80];
        BignCurveParameters decoded = _codec.Decode(der).Parameters!;

        Assert.Multiple(() =>
        {
            Assert.That(Contains(der, expectedP), Is.True, "P получает ведущий нулевой октет и обратный порядок байтов");
            Assert.That(Contains(der, new byte[] { 0x02, 0x01, 0x01 }), Is.True, "Q=1 кодируется минимально");
            Assert.That(Contains(der, new byte[] { 0x02, 0x01, 0x02 }), Is.True, "cofactor=2 присутствует");
            Assert.That(decoded.P.ToArray(), Is.EqualTo(p));
            Assert.That(decoded.Q.ToArray(), Is.EqualTo(q), "младшие байты дополняются нулями до n");
            Assert.That(decoded.Cofactor, Is.EqualTo(2));
        });
    }

    [Test]
    public void Decode_InvalidVersionFieldTypeIntegerSeedAndCofactor_Rejected()
    {
        byte[] valid = _codec.Encode(BignDomainParameters.Specified(
            BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1)));
        byte[] wrongVersion = Replace(valid, [0x02, 0x01, 0x01], [0x02, 0x01, 0x02]);
        byte[] wrongField = Replace(valid,
            BignHex.ToBytes("06 0A 2A 70 00 02 00 22 65 2D 04 01"),
            BignHex.ToBytes("06 0A 2A 70 00 02 00 22 65 2D 04 02"));
        byte[] nonMinimalP = Replace(valid, [0x02, 0x21, 0x00], [0x02, 0x22, 0x00, 0x00]);
        byte[] zeroSeed = Replace(valid, [0x03, 0x09, 0x00], [0x03, 0x01, 0x00]);

        Assert.That(() => _codec.Decode(wrongVersion), Throws.ArgumentException.With.Message.Contains("ASN-009"));
        Assert.That(() => _codec.Decode(wrongField), Throws.ArgumentException.With.Message.Contains("ASN-009"));
        Assert.That(() => _codec.Decode(nonMinimalP), Throws.ArgumentException);
        Assert.That(() => _codec.Decode(zeroSeed), Throws.ArgumentException);
        Assert.That(() => _codec.Decode([.. valid, 0x02, 0x01, 0x00]), Throws.ArgumentException);
    }

    [Test]
    public void Decode_NonCanonicalWrongTagsAndTrailingBytes_Rejected()
    {
        byte[] valid = _codec.Encode(BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1"));
        byte[][] invalid =
        [
            [], [0x30], [0x04, 0x00], [0x05, 0x01, 0x00], [.. valid, 0],
            BignHex.ToBytes("06 81 0A 2A 70 00 02 00 22 65 2D 03 01"),
            BignHex.ToBytes("06 0A 2A 70 00 02 00 22 65 2D 03 04")
        ];
        foreach (byte[] der in invalid)
            Assert.That(() => _codec.Decode(der), Throws.ArgumentException, Convert.ToHexString(der));

        Assert.That(() => BignDomainParameters.Named(null!),
            Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
        Assert.That(() => BignDomainParameters.Named("1.2.3"),
            Throws.ArgumentException.With.Message.Contains("ASN-008"));
        Assert.That(() => _codec.Encode(null!),
            Throws.ArgumentNullException.With.Message.Contains("ASN-001"));
    }

    private static BignCurveParameters WithParameters(BignCurveParameters source, byte[]? p = null, byte[]? q = null, byte? cofactor = null) =>
        new(source.Level, p ?? source.P.ToArray(), source.A.ToArray(), source.B.ToArray(), source.Seed.ToArray(),
            source.Gx.ToArray(), source.Gy.ToArray(), q ?? source.Q.ToArray(), cofactor ?? source.Cofactor);

    private static void AssertParametersEqual(BignCurveParameters expected, BignCurveParameters actual, bool ignoreGx)
    {
        Assert.Multiple(() =>
        {
            Assert.That(actual.Level, Is.EqualTo(expected.Level));
            Assert.That(actual.P.ToArray(), Is.EqualTo(expected.P.ToArray()));
            Assert.That(actual.A.ToArray(), Is.EqualTo(expected.A.ToArray()));
            Assert.That(actual.B.ToArray(), Is.EqualTo(expected.B.ToArray()));
            Assert.That(actual.Seed.ToArray(), Is.EqualTo(expected.Seed.ToArray()));
            Assert.That(actual.Gy.ToArray(), Is.EqualTo(expected.Gy.ToArray()));
            Assert.That(actual.Q.ToArray(), Is.EqualTo(expected.Q.ToArray()));
            if (!ignoreGx)
                Assert.That(actual.Gx.ToArray(), Is.EqualTo(expected.Gx.ToArray()));
        });
    }

    private static bool Contains(byte[] source, byte[] pattern)
    {
        for (int i = 0; i <= source.Length - pattern.Length; i++)
            if (source.AsSpan(i, pattern.Length).SequenceEqual(pattern))
                return true;
        return false;
    }

    private static byte[] Replace(byte[] source, byte[] oldValue, byte[] newValue)
    {
        for (int i = 0; i <= source.Length - oldValue.Length; i++)
        {
            if (!source.AsSpan(i, oldValue.Length).SequenceEqual(oldValue))
                continue;
            byte[] result = new byte[source.Length - oldValue.Length + newValue.Length];
            source[..i].CopyTo(result, 0);
            newValue.CopyTo(result, i);
            source[(i + oldValue.Length)..].CopyTo(result, i + newValue.Length);
            return result;
        }
        throw new ArgumentException("Шаблон не найден.");
    }
}
