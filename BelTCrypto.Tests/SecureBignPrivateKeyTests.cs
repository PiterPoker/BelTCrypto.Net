using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Factories;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Защищённое хранение личного ключа bign")]
public class SecureBignPrivateKeyTests
{
    [TestCase(BignNamedCurve.Curve256V1, 32)]
    [TestCase(BignNamedCurve.Curve384V1, 48)]
    [TestCase(BignNamedCurve.Curve512V1, 64)]
    public void Create_SupportedLengths_UnmasksOriginalKey(BignNamedCurve curve, int expectedLength)
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
        byte[] privateKey = new byte[expectedLength];
        privateKey[0] = 7;
        Guid id = Guid.NewGuid();
        using var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey, id);
        byte[] destination = new byte[expectedLength];
        int calls = 0;

        try
        {
            key.UseKey(d =>
            {
                calls++;
                Assert.That(d.ToArray(), Is.EqualTo(privateKey));
            });
            key.UnmaskInto(destination);
            Assert.That(destination, Is.EqualTo(privateKey));
        }
        finally
        {
            Array.Clear(destination);
        }

        Assert.Multiple(() =>
        {
            Assert.That(key.Id, Is.EqualTo(id));
            Assert.That(key.Parameters, Is.SameAs(parameters));
            Assert.That(key.KeyLength, Is.EqualTo(expectedLength));
            Assert.That(calls, Is.EqualTo(1));
            Assert.That(destination, Is.All.Zero);
        });
    }

    [Test]
    public void Create_WithoutId_GeneratesNonEmptyId()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] privateKey = new byte[32];
        privateKey[0] = 1;
        using var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey);
        Assert.That(key.Id, Is.Not.EqualTo(Guid.Empty));
    }

    [Test]
    public void Create_InvalidArguments_Throws()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] valid = new byte[32];
        valid[0] = 1;

        Assert.Multiple(() =>
        {
            Assert.Throws<ArgumentNullException>(() => SecureBignPrivateKeyFactory.Create(null!, valid));
            Assert.Throws<ArgumentException>(() => SecureBignPrivateKeyFactory.Create(parameters, new byte[31]));
            Assert.Throws<ArgumentException>(() => SecureBignPrivateKeyFactory.Create(parameters, new byte[32]));
            Assert.Throws<ArgumentException>(() => SecureBignPrivateKeyFactory.Create(parameters, parameters.Q));
            Assert.Throws<ArgumentException>(() => SecureBignPrivateKeyFactory.Create(parameters, valid, Guid.Empty));
        });
    }

    [Test]
    public void UseKey_NullOperation_Throws()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] privateKey = new byte[32];
        privateKey[0] = 1;
        using var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey);
        Assert.Throws<ArgumentNullException>(() => key.UseKey(null!));
    }

    [Test]
    public void UnmaskInto_WrongLength_Throws()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] privateKey = new byte[32];
        privateKey[0] = 1;
        using var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey);
        Assert.Throws<ArgumentException>(() => key.UnmaskInto(new byte[31]));
    }

    [Test]
    public void UseKey_OperationThrows_PropagatesSameException()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] privateKey = new byte[32];
        privateKey[0] = 1;
        using var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey);
        var expected = new InvalidOperationException("Ошибка операции.");

        InvalidOperationException? actual = Assert.Throws<InvalidOperationException>(
            () => key.UseKey(_ => throw expected));

        Assert.That(actual, Is.SameAs(expected));
    }

    [Test]
    public void Dispose_IsIdempotentAndRejectsSecretOperations()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        byte[] privateKey = new byte[32];
        privateKey[0] = 1;
        var key = SecureBignPrivateKeyFactory.Create(parameters, privateKey);

        key.Dispose();
        key.Dispose();

        Assert.Multiple(() =>
        {
            Assert.That(key.Parameters, Is.SameAs(parameters));
            Assert.That(key.KeyLength, Is.EqualTo(32));
            Assert.Throws<ObjectDisposedException>(() => key.UseKey(_ => { }));
            Assert.Throws<ObjectDisposedException>(() => key.UnmaskInto(new byte[32]));
        });
    }
}
