using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Managed-провайдеры bign с защищённым личным ключом")]
public class ManagedBignProviderTests
{
    private const string Oid = "06092A7000020022651F51";
    private const string D = "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string E = "79628979 DF369BEB 94DEF329 9476AED4 14F39148 AA69E31A 7397E8AA 70578AB3";
    private const string Message = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B890B";
    private const string Hash = "9D02EE44 6FB6A29F E5C982D4 B13AF9D3 E90861BC 4CEF27CF 306BFB0B 174A154A";
    private const string AdditionalData = "BE329713 43FC9A48 A02A885F 194B09A1 7ECDA4D0 1544AF";
    private const string Id = "B194BAC8 0A08F53B 366D008E 58";
    private const string IdHash = "ABEF9725 D4C5A835 97A367D1 4494CC25 42F20F65 9DDFECC9 61A3EC55 0CBA8C75";
    private const string Header = "E12BDC1A E28257EC 703FCCF0 95EE8DF1";
    private const string Token = "4856093A 0F6C1301 5FC8E15F 1B23A762 02D2F4BA 6E5EC52B 78658477 F6486DE6 87AFAEEA 0EF7BC13 26A7DCE7 A10BA10E 3F91C012 6044B222 67BF30BD 6F1DA29E 0647CF39 C1D59A56 BB0194E0 F4F8A2BB";
    private const string TransportKey = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D";

    private BignCurveParameters _parameters = null!;

    [SetUp]
    public void SetUp() => _parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);

    [Test]
    public void Signature_DeterministicOperations_MatchCore()
    {
        byte[] privateKey = BignHex.ToBytes(D);
        byte[] message = BignHex.ToBytes(Message);
        byte[] hash = BignHex.ToBytes(Hash);
        byte[] additionalData = BignHex.ToBytes(AdditionalData);
        byte[] expected = new byte[48];
        byte[] expectedHash = new byte[48];
        byte[] actual = new byte[48];
        byte[] actualHash = new byte[48];
        var core = BignSignatureServiceFactory.Create();
        core.SignDeterministic(_parameters, message, privateKey, additionalData, expected);
        core.SignHash(_parameters, BignHex.ToBytes(Oid), hash, privateKey, additionalData, expectedHash);
        using ISecureBignPrivateKey key = SecureBignPrivateKeyFactory.Create(_parameters, privateKey);
        var provider = ManagedBignProviderFactory.CreateSignature();

        provider.SignDeterministic(key, message, additionalData, actual);
        provider.SignHashDeterministic(key, BignHex.ToBytes(Oid), hash, additionalData, actualHash);

        Assert.Multiple(() =>
        {
            Assert.That(actual, Is.EqualTo(expected));
            Assert.That(actualHash, Is.EqualTo(expectedHash));
        });
    }

    [Test]
    public void IdentitySignature_DeterministicOperations_MatchCore()
    {
        byte[] privateKey = BignHex.ToBytes(E);
        byte[] id = BignHex.ToBytes(Id);
        byte[] message = BignHex.ToBytes(Message);
        byte[] idHash = BignHex.ToBytes(IdHash);
        byte[] messageHash = BignHex.ToBytes(Hash);
        byte[] additionalData = BignHex.ToBytes(AdditionalData);
        byte[] expected = new byte[48];
        byte[] expectedHash = new byte[48];
        byte[] actual = new byte[48];
        byte[] actualHash = new byte[48];
        var core = BignIdentitySignatureServiceFactory.Create();
        core.SignDeterministic(_parameters, id, message, privateKey, additionalData, expected);
        core.SignHash(_parameters, BignHex.ToBytes(Oid), idHash, messageHash, privateKey, additionalData, expectedHash);
        using ISecureBignPrivateKey key = SecureBignPrivateKeyFactory.Create(_parameters, privateKey);
        var provider = ManagedBignProviderFactory.CreateIdentitySignature();

        provider.SignDeterministic(key, id, message, additionalData, actual);
        provider.SignHashDeterministic(key, BignHex.ToBytes(Oid), idHash, messageHash, additionalData, actualHash);

        Assert.Multiple(() =>
        {
            Assert.That(actual, Is.EqualTo(expected));
            Assert.That(actualHash, Is.EqualTo(expectedHash));
        });
    }

    [Test]
    public void KeyTransport_TryUnwrap_MatchesCore()
    {
        byte[] privateKey = BignHex.ToBytes(D);
        byte[] token = BignHex.ToBytes(Token);
        byte[] header = BignHex.ToBytes(Header);
        byte[] expected = new byte[32];
        byte[] actual = new byte[32];
        Assert.That(BignKeyTransportFactory.Create().TryUnwrap(_parameters, token, header, privateKey, expected), Is.True);
        using ISecureBignPrivateKey key = SecureBignPrivateKeyFactory.Create(_parameters, privateKey);
        var provider = ManagedBignProviderFactory.CreateKeyTransport();

        bool valid = provider.TryUnwrap(key, token, header, actual);

        Assert.Multiple(() =>
        {
            Assert.That(valid, Is.True);
            Assert.That(actual, Is.EqualTo(expected));
            Assert.That(actual, Is.EqualTo(BignHex.ToBytes(TransportKey)));
        });
    }

    [Test]
    public void KeyTransport_InvalidToken_ReturnsFalseAndClearsOutput()
    {
        byte[] privateKey = BignHex.ToBytes(D);
        byte[] token = BignHex.ToBytes(Token);
        token[^1] ^= 1;
        byte[] output = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        using ISecureBignPrivateKey key = SecureBignPrivateKeyFactory.Create(_parameters, privateKey);
        var provider = ManagedBignProviderFactory.CreateKeyTransport();

        Assert.Multiple(() =>
        {
            Assert.That(provider.TryUnwrap(key, token, BignHex.ToBytes(Header), output), Is.False);
            Assert.That(output, Is.All.Zero);
        });
    }

    [Test]
    public void Providers_InvalidArgumentsAndDisposedKey_ThrowAndClearSignature()
    {
        byte[] privateKey = BignHex.ToBytes(D);
        byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();
        var signatureProvider = ManagedBignProviderFactory.CreateSignature();
        var identityProvider = ManagedBignProviderFactory.CreateIdentitySignature();
        var transportProvider = ManagedBignProviderFactory.CreateKeyTransport();
        var key = SecureBignPrivateKeyFactory.Create(_parameters, privateKey);

        Assert.Throws<ArgumentException>(() => signatureProvider.SignHashDeterministic(
            key, BignHex.ToBytes(Oid), new byte[31], default, signature));
        Assert.That(signature, Is.All.Zero);
        signature.AsSpan().Fill(0xA5);
        Assert.Throws<ArgumentException>(() => identityProvider.SignHashDeterministic(
            key, BignHex.ToBytes(Oid), new byte[32], new byte[31], default, signature));
        Assert.That(signature, Is.All.Zero);
        Assert.Throws<ArgumentNullException>(() => signatureProvider.SignDeterministic(null!, default, default, signature));
        Assert.Throws<ArgumentNullException>(() => identityProvider.SignDeterministic(null!, default, default, default, signature));
        Assert.Throws<ArgumentNullException>(() => transportProvider.TryUnwrap(null!, default, default, default));

        key.Dispose();
        signature.AsSpan().Fill(0xA5);
        Assert.Throws<ObjectDisposedException>(() => signatureProvider.SignDeterministic(key, default, default, signature));
        Assert.That(signature, Is.All.Zero);
        Assert.Throws<ObjectDisposedException>(() => identityProvider.SignDeterministic(key, default, default, default, signature));
        Assert.Throws<ObjectDisposedException>(() => transportProvider.TryUnwrap(key, default, default, default));
    }
}
