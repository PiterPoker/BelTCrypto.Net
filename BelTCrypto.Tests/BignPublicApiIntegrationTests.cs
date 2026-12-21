using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Сквозные сценарии публичного API bign")]
public class BignPublicApiIntegrationTests
{
    [Test]
    public void CoreFactories_ReturnPublicContracts()
    {
        Assert.Multiple(() =>
        {
            Assert.That(BignSignatureServiceFactory.Create(), Is.InstanceOf<IBignSignatureService>());
            Assert.That(BignKeyTransportFactory.Create(), Is.InstanceOf<IBignKeyTransport>());
            Assert.That(BignIdentitySignatureServiceFactory.Create(), Is.InstanceOf<IBignIdentitySignatureService>());
            Assert.That(BignKeyServiceFactory.Create(), Is.InstanceOf<IBignKeyService>());
            Assert.That(BignOidCodecFactory.Create(), Is.InstanceOf<IBignOidCodec>());
            Assert.That(BignAsn1CodecFactory.CreateAlgorithmIdentifier(), Is.InstanceOf<IBignAlgorithmIdentifierCodec>());
            Assert.That(BignAsn1CodecFactory.CreateDomainParameters(), Is.InstanceOf<IBignDomainParametersCodec>());
            Assert.That(BignAsn1CodecFactory.CreateSubjectPublicKeyInfo(), Is.InstanceOf<IBignSubjectPublicKeyInfoCodec>());
            Assert.That(BignAsn1CodecFactory.CreateSignatureValue(), Is.InstanceOf<IBignSignatureValueCodec>());
            Assert.That(BignAsn1CodecFactory.CreateKeyToken(), Is.InstanceOf<IBignKeyTokenCodec>());
        });
    }

    [Test]
    public void ProtectedKey_SignatureAndVerification_WorkEndToEnd()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        using BignKeyPair pair = BignKeyServiceFactory.Create().GenerateKeyPair(parameters);
        using ISecureBignPrivateKey privateKey = SecureBignPrivateKeyFactory.Create(parameters, pair.PrivateKey);
        byte[] message = "bign integration"u8.ToArray();
        byte[] signature = new byte[48];

        ManagedBignProviderFactory.CreateSignature().SignDeterministic(privateKey, message, default, signature);

        Assert.That(BignSignatureServiceFactory.Create().Verify(parameters, message, signature, pair.PublicKey), Is.True);
        signature[0] ^= 1;
        Assert.That(BignSignatureServiceFactory.Create().Verify(parameters, message, signature, pair.PublicKey), Is.False);
    }

    [Test]
    public void ProtectedKey_TransportTokenDerRoundTrip_WorkEndToEnd()
    {
        BignCurveParameters parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        using BignKeyPair pair = BignKeyServiceFactory.Create().GenerateKeyPair(parameters);
        using ISecureBignPrivateKey privateKey = SecureBignPrivateKeyFactory.Create(parameters, pair.PrivateKey);
        byte[] key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] header = new byte[16];
        byte[] token = new byte[80];
        BignKeyTransportFactory.Create().Wrap(parameters, key, header, pair.PublicKey, token);

        var codec = BignAsn1CodecFactory.CreateKeyToken();
        byte[] decodedToken = codec.Decode(codec.Encode(token));
        byte[] restored = new byte[key.Length];
        bool valid = ManagedBignProviderFactory.CreateKeyTransport().TryUnwrap(privateKey, decodedToken, header, restored);

        Assert.Multiple(() =>
        {
            Assert.That(valid, Is.True);
            Assert.That(restored, Is.EqualTo(key));
        });
    }
}
