using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты DER-кодека идентификаторов алгоритмов brng
/// (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// </summary>
[TestFixture]
public class BrngOidCodecTests
{
    private static readonly (BrngAlgorithmId Id, string Dotted)[] KnownOids =
    [
        (BrngAlgorithmId.HmacHspec, "1.2.112.0.2.0.34.101.47.11"),
        (BrngAlgorithmId.HmacHbelt, "1.2.112.0.2.0.34.101.47.12"),
        (BrngAlgorithmId.BrngCtrHspec, "1.2.112.0.2.0.34.101.47.21"),
        (BrngAlgorithmId.BrngCtrHbelt, "1.2.112.0.2.0.34.101.47.22"),
        (BrngAlgorithmId.BrngCtrStb11761, "1.2.112.0.2.0.34.101.47.23"),
        (BrngAlgorithmId.BrngHmacHspec, "1.2.112.0.2.0.34.101.47.31"),
        (BrngAlgorithmId.BrngHmacHbelt, "1.2.112.0.2.0.34.101.47.32"),
        (BrngAlgorithmId.HotpHspec, "1.2.112.0.2.0.34.101.47.111"),
        (BrngAlgorithmId.HotpHbelt, "1.2.112.0.2.0.34.101.47.112"),
        (BrngAlgorithmId.TotpHspec, "1.2.112.0.2.0.34.101.47.121"),
        (BrngAlgorithmId.TotpHbelt, "1.2.112.0.2.0.34.101.47.122"),
        (BrngAlgorithmId.OcraHspec, "1.2.112.0.2.0.34.101.47.131"),
        (BrngAlgorithmId.OcraHbelt, "1.2.112.0.2.0.34.101.47.132"),
    ];

    private readonly IBrngOidCodec _codec = BrngOidFactory.Create();

    [Test]
    [Description("AC-7: все 13 OID кодируются в DER и декодируются обратно в исходную строку.")]
    public void RoundTrip_AllThirteenOids_ReturnsOriginalString()
    {
        foreach (var (_, dotted) in KnownOids)
        {
            byte[] der = _codec.Encode(dotted);
            string decoded = _codec.Decode(der);
            Assert.That(decoded, Is.EqualTo(dotted));
        }
    }

    [Test]
    [Description("AC-7: DER корневого OID brng совпадает с ручным эталоном.")]
    public void Encode_RootOid_ReturnsExpectedDer()
    {
        byte[] der = _codec.Encode("1.2.112.0.2.0.34.101.47");
        byte[] expected = [0x06, 0x08, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x2F];
        Assert.That(der, Is.EqualTo(expected));
    }

    [Test]
    [Description("AC-7: DER OID с трёхзначным номером (hotp-hspec = .111) совпадает с ручным эталоном.")]
    public void Encode_HotpHspecOid_ReturnsExpectedDer()
    {
        byte[] der = _codec.Encode("1.2.112.0.2.0.34.101.47.111");
        byte[] expected = [0x06, 0x09, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x2F, 0x6F];
        Assert.That(der, Is.EqualTo(expected));
    }

    [Test]
    [Description("AC-8 (BRNG-013): длинная форма длины при короткой (0x81) отклоняется.")]
    public void Decode_LongFormLengthForShortValue_ThrowsArgumentException()
    {
        // 06 81 08 ... — длина 8, представлена в длинной форме.
        byte[] nonCanonical = [0x06, 0x81, 0x08, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x2F];
        var ex = Assert.Throws<ArgumentException>(() => _codec.Decode(nonCanonical));
        Assert.That(ex!.Message, Does.Contain("BRNG-013"));
    }

    [Test]
    [Description("AC-8 (BRNG-013): не минимальный base-128-код (ведущая группа 0x80) отклоняется.")]
    public void Decode_NonMinimalBase128Code_ThrowsArgumentException()
    {
        // Последний субидентификатор 0x2F закодирован как 0x80 0x2F.
        byte[] nonMinimal = [0x06, 0x09, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x80, 0x2F];
        var ex = Assert.Throws<ArgumentException>(() => _codec.Decode(nonMinimal));
        Assert.That(ex!.Message, Does.Contain("BRNG-013"));
    }

    [Test]
    [Description("AC-8 (BRNG-013): невалидная строка OID отклоняется при кодировании.")]
    public void Encode_InvalidString_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(() => _codec.Encode("1.2.abc.47"));
        Assert.That(ex!.Message, Does.Contain("BRNG-013"));
    }

    [Test]
    [Description("AC-8 (BRNG-013): нулевой OID отклоняется.")]
    public void Encode_NullString_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => _codec.Encode(null!));
    }

    [Test]
    [Description("AC-7/AC-8: DottedOf и IdOf дают обратные соответствия для всех 13 значений.")]
    public void DottedOf_And_IdOf_AllThirteenValues_RoundTrip()
    {
        foreach (var (id, dotted) in KnownOids)
        {
            Assert.That(_codec.DottedOf(id), Is.EqualTo(dotted), $"DottedOf({id})");
            Assert.That(_codec.IdOf(dotted), Is.EqualTo(id), $"IdOf({dotted})");
        }
    }

    [Test]
    [Description("AC-8 (BRNG-013): неизвестный OID в IdOf отклоняется.")]
    public void IdOf_UnknownOid_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(() => _codec.IdOf("1.2.112.0.2.0.34.101.47.99"));
        Assert.That(ex!.Message, Does.Contain("BRNG-013"));
    }

    [Test]
    [Description("AC-8 (BRNG-013): корневой OID brng не является идентификатором алгоритма.")]
    public void IdOf_RootOid_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _codec.IdOf("1.2.112.0.2.0.34.101.47"));
    }

    [Test]
    [Description("AC-8 (BRNG-013): невалидный DER (обрезанный вход) отклоняется.")]
    public void Decode_TruncatedDer_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _codec.Decode(new byte[] { 0x06 }));
    }
}
