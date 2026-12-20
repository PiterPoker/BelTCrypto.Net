using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
public sealed class BignOidCodecTests
{
    private IBignOidCodec _codec = null!;

    [SetUp]
    public void SetUp() => _codec = BignOidCodecFactory.Create();

    [Test]
    [Description("AC-1: эталон belt-hash из Приложения А")]
    public void BeltHashOid_MatchesStandardVector()
    {
        const string oid = "1.2.112.0.2.0.34.101.31.81";
        byte[] der = _codec.Encode(oid);

        Assert.Multiple(() =>
        {
            Assert.That(Convert.ToHexString(der), Is.EqualTo("06092A7000020022651F51"));
            Assert.That(_codec.Decode(der), Is.EqualTo(new uint[] { 1, 2, 112, 0, 2, 0, 34, 101, 31, 81 }));
            Assert.That(_codec.DecodeToString(der), Is.EqualTo(oid));
        });
    }

    [TestCase("1.2.112.0.2.0.34.101.45.3.1", "060A2A7000020022652D0301")]
    [TestCase("1.2.112.0.2.0.34.101.45.3.2", "060A2A7000020022652D0302")]
    [TestCase("1.2.112.0.2.0.34.101.45.3.3", "060A2A7000020022652D0303")]
    [Description("AC-2: OID встроенных кривых")]
    public void CurveOids_RoundTrip(string oid, string expectedDer)
    {
        byte[] der = _codec.Encode(oid);
        Assert.Multiple(() =>
        {
            Assert.That(Convert.ToHexString(der), Is.EqualTo(expectedDer));
            Assert.That(_codec.DecodeToString(der), Is.EqualTo(oid));
        });
    }

    [TestCase(0U, "00")]
    [TestCase(127U, "7F")]
    [TestCase(128U, "8100")]
    [TestCase(16383U, "FF7F")]
    [TestCase(16384U, "818000")]
    [TestCase(uint.MaxValue, "8FFFFFFF7F")]
    [Description("AC-3 и AC-4: границы base-128")]
    public void Base128Boundaries_RoundTrip(uint value, string expectedValue)
    {
        byte[] der = _codec.Encode(new uint[] { 0, 0, value });
        Assert.Multiple(() =>
        {
            Assert.That(Convert.ToHexString(der)[^expectedValue.Length..], Is.EqualTo(expectedValue));
            Assert.That(_codec.Decode(der), Is.EqualTo(new uint[] { 0, 0, value }));
        });
    }

    [TestCase(127, false)]
    [TestCase(128, true)]
    [TestCase(256, true)]
    [Description("AC-5 и AC-6: короткая и длинная формы длины")]
    public void LengthForms_AreCanonical(int valueLength, bool longForm)
    {
        uint[] components = Enumerable.Repeat(0U, valueLength).Prepend(0U).ToArray();
        byte[] der = _codec.Encode(components);

        Assert.Multiple(() =>
        {
            Assert.That(der[1] == 0x80, Is.False);
            Assert.That(_codec.Decode(der), Is.EqualTo(components));
        });
        if (longForm)
        {
            int count = valueLength < 256 ? 1 : 2;
            Assert.Multiple(() =>
            {
                Assert.That(der[1], Is.EqualTo(0x80 | count));
                Assert.That(der[2], Is.EqualTo(valueLength >> ((count - 1) * 8)));
            });
        }
        else
        {
            Assert.That(der[1], Is.EqualTo(valueLength));
        }
    }

    [TestCase("")]
    [TestCase("1")]
    [TestCase("3.1")]
    [TestCase("0.40")]
    [TestCase("1.40")]
    [TestCase("-1.1")]
    [TestCase("1..1")]
    [TestCase(".1.1")]
    [TestCase("1.1.")]
    [TestCase("1. 1")]
    [TestCase("1.a")]
    [TestCase("4294967296.1")]
    [Description("AC-7: недопустимые строки и компоненты")]
    public void InvalidDottedOid_Throws(string oid) =>
        Assert.Throws<ArgumentException>(() => _codec.Encode(oid));

    [Test]
    public void NullAndShortInputs_Throw()
    {
        Assert.Multiple(() =>
        {
            Assert.Throws<ArgumentNullException>(() => _codec.Encode((string)null!));
            Assert.Throws<ArgumentNullException>(() => _codec.Encode((IReadOnlyList<uint>)null!));
            Assert.Throws<ArgumentException>(() => _codec.Encode(Array.Empty<uint>()));
            Assert.Throws<ArgumentException>(() => _codec.Encode(new uint[] { 1 }));
        });
    }

    [Test]
    [Description("AC-8: первый компонент 2 и большой второй")]
    public void FirstComponentTwo_AllowsLargeSecond()
    {
        uint[] components = { 2, 40, 2, uint.MaxValue };
        Assert.That(_codec.Decode(_codec.Encode(components)), Is.EqualTo(components));
        Assert.Throws<ArgumentException>(() => _codec.Encode(new uint[] { 2, uint.MaxValue }));
    }

    [TestCase("050100", "OID-004")]
    [TestCase("06", "OID-004")]
    [TestCase("068000", "OID-004")]
    [TestCase("0600", "OID-001")]
    [TestCase("06012A00", "OID-005")]
    [TestCase("0681", "OID-005")]
    [TestCase("06022A", "OID-005")]
    [TestCase("06012AFF", "OID-005")]
    [Description("AC-9: неверная структура и длина")]
    public void InvalidStructure_Throws(string der, string errorCode)
    {
        var exception = Assert.Throws<ArgumentException>(() => _codec.Decode(Convert.FromHexString(der)));
        Assert.That(exception!.Message, Does.StartWith(errorCode));
    }

    [TestCase("06817F" + "00", "OID-006")]
    [TestCase("06820080" + "00", "OID-006")]
    [TestCase("06820100" + "00", "OID-005")]
    [Description("AC-10: неканоническая длина")]
    public void NonCanonicalLength_Throws(string der, string errorCode)
    {
        var exception = Assert.Throws<ArgumentException>(() => _codec.Decode(Convert.FromHexString(der)));
        Assert.That(exception!.Message, Does.StartWith(errorCode));
    }

    [TestCase("06022A80")]
    [TestCase("06032A8000")]
    [Description("AC-11: обрыв и неканонический base-128")]
    public void InvalidBase128_Throws(string der)
    {
        var exception = Assert.Throws<ArgumentException>(() => _codec.Decode(Convert.FromHexString(der)));
        Assert.That(exception!.Message, Does.StartWith("OID-008"));
    }

    [Test]
    [Description("AC-12: переполнение при декодировании")]
    public void OverflowBase128_Throws()
    {
        byte[] der = Convert.FromHexString("06072A90FFFFFFFF7F");
        var exception = Assert.Throws<ArgumentException>(() => _codec.Decode(der));
        Assert.That(exception!.Message, Does.StartWith("OID-009"));
    }

    [Test]
    [Description("AC-13: детерминированность и неизменность входа")]
    public void Encoding_IsDeterministicAndDoesNotMutateInput()
    {
        uint[] components = { 1, 2, 840, 113549 };
        uint[] snapshot = (uint[])components.Clone();
        byte[] first = _codec.Encode(components);
        byte[] second = _codec.Encode("01.02.0840.0113549");

        Assert.Multiple(() =>
        {
            Assert.That(second, Is.EqualTo(first));
            Assert.That(components, Is.EqualTo(snapshot));
            Assert.That(_codec.Encode(_codec.Decode(first)), Is.EqualTo(first));
        });
    }
}
