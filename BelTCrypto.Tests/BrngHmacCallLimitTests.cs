using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Tests;

/// <summary>
/// Контрактный лимит вызовов HMAC (2³² на ISecureCryptoKey.Id, AC-2).
/// </summary>
[TestFixture]
public class BrngHmacCallLimitTests
{
    [Test]
    public void NewKey_HasFullLimit()
    {
        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();

        Assert.That(provider.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit));
    }

    [Test]
    public void ComputeMac_DecrementsRemainingCalls()
    {
        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();

        var mac = new byte[32];
        provider.ComputeMac(key, ReadOnlySpan<byte>.Empty, mac);

        Assert.That(provider.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit - 1));
    }

    [Test]
    public void VerifyMac_AlsoDecrementsRemainingCalls()
    {
        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        using IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();

        provider.VerifyMac(key, ReadOnlySpan<byte>.Empty, new byte[32]);

        Assert.That(provider.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit - 1));
    }

    [Test]
    public void NewProviderOnSameKey_ContinuesFromSharedLimit()
    {
        // Лимит привязан к Id ключа и хранится во внешнем process-wide отслеживателе:
        // новый провайдер продолжает с того же остатка.
        using var key = SecureCryptoKeyFactory.Create(new byte[32]);

        using (IManagedBrngHmacProvider first = BrngManagedProviderFactory.CreateHmacProvider())
        {
            first.ComputeMac(key, ReadOnlySpan<byte>.Empty, new byte[32]);
        }

        using IManagedBrngHmacProvider second = BrngManagedProviderFactory.CreateHmacProvider();
        second.ComputeMac(key, ReadOnlySpan<byte>.Empty, new byte[32]);

        Assert.Multiple(() =>
        {
            Assert.That(second.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit - 2));
            Assert.That(second.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit - 2));
        });
    }

    [Test]
    public void NewKeyWithSameMaterial_HasFullLimit()
    {
        // Новый SecureCryptoKey (новый Id) на том же материале — новый ключевой контекст.
        byte[] material = new byte[32];
        RandomNumberGenerator.Fill(material);

        using var first = SecureCryptoKeyFactory.Create(material);
        using (IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider())
        {
            provider.ComputeMac(first, ReadOnlySpan<byte>.Empty, new byte[32]);
        }

        using var second = SecureCryptoKeyFactory.Create(material);
        using IManagedBrngHmacProvider provider2 = BrngManagedProviderFactory.CreateHmacProvider();
        Assert.That(provider2.RemainingCalls, Is.EqualTo(IManagedBrngHmacProvider.BrngHmacCallLimit));
    }

    [Test]
    public void DisposedProvider_ThrowsOnRemainingCalls()
    {
        IManagedBrngHmacProvider provider = BrngManagedProviderFactory.CreateHmacProvider();
        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = provider.RemainingCalls);
    }
}
