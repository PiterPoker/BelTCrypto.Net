using BelTCrypto.Core;

namespace BelTCrypto.Tests;

/// <summary>
/// Тесты перечисления идентификаторов алгоритмов brng
/// (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// </summary>
[TestFixture]
public class BrngAlgorithmIdTests
{
    [Test]
    [Description("AC-7: значения перечисления равны номерам последних компонентов OID.")]
    public void EnumValues_MatchOidArcNumbers()
    {
        Assert.Multiple(() =>
        {
            Assert.That((int)BrngAlgorithmId.HmacHspec, Is.EqualTo(11));
            Assert.That((int)BrngAlgorithmId.HmacHbelt, Is.EqualTo(12));
            Assert.That((int)BrngAlgorithmId.BrngCtrHspec, Is.EqualTo(21));
            Assert.That((int)BrngAlgorithmId.BrngCtrHbelt, Is.EqualTo(22));
            Assert.That((int)BrngAlgorithmId.BrngCtrStb11761, Is.EqualTo(23));
            Assert.That((int)BrngAlgorithmId.BrngHmacHspec, Is.EqualTo(31));
            Assert.That((int)BrngAlgorithmId.BrngHmacHbelt, Is.EqualTo(32));
            Assert.That((int)BrngAlgorithmId.HotpHspec, Is.EqualTo(111));
            Assert.That((int)BrngAlgorithmId.HotpHbelt, Is.EqualTo(112));
            Assert.That((int)BrngAlgorithmId.TotpHspec, Is.EqualTo(121));
            Assert.That((int)BrngAlgorithmId.TotpHbelt, Is.EqualTo(122));
            Assert.That((int)BrngAlgorithmId.OcraHspec, Is.EqualTo(131));
            Assert.That((int)BrngAlgorithmId.OcraHbelt, Is.EqualTo(132));
        });
    }

    [Test]
    [Description("AC-7: перечисление содержит ровно 13 значений.")]
    public void Enum_ContainsExactlyThirteenValues()
    {
        var values = Enum.GetValues<BrngAlgorithmId>();
        Assert.That(values, Has.Length.EqualTo(13));
    }
}
