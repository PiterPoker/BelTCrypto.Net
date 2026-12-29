using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using BelTCrypto.Net.Services;
using System.Security.Cryptography;

namespace BelTCrypto.Tests;

/// <summary>
/// Сервис PRNG-CTR: запрет повторного использования пары (K, S) (AC-3, BRNG-NET-202),
/// автоматическая ротация с событием OnRotated, внешний Reseed.
/// </summary>
[TestFixture]
public class BrngCtrCryptoServiceTests
{
    private static (ISecureCryptoKey Key, ISecureCryptoKey Seed) CreatePair()
    {
        var keyMaterial = new byte[32];
        var seedMaterial = new byte[32];
        RandomNumberGenerator.Fill(keyMaterial);
        RandomNumberGenerator.Fill(seedMaterial);
        return (SecureCryptoKeyFactory.Create(keyMaterial), SecureCryptoKeyFactory.Create(seedMaterial));
    }

    [Test]
    public void Generate_TwiceOnSamePair_ThrowsBrngNet202()
    {
        using var service = BrngServiceFactory.CreateCtrService();
        var (key, seed) = CreatePair();
        using (key)
        using (seed)
        {
            var output = new byte[32];
            service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false);
            var ex = Assert.Throws<CryptographicException>(() =>
                service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false));
            Assert.That(ex!.Message, Does.Contain("BRNG-NET-202"));
        }
    }

    [Test]
    public void Generate_AutoRotate_UsesNewSeedAndRaisesOnRotated()
    {
        using var service = BrngServiceFactory.CreateCtrService();
        var (key, seed) = CreatePair();
        using (key)
        using (seed)
        {
            uint marker = 0;
            int eventCount = 0;
            service.OnRotated += m => { marker = m; eventCount++; };

            var output1 = new byte[32];
            var output2 = new byte[32];
            service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, output1, autoRotate: true);
            service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, output2, autoRotate: true);

            Assert.Multiple(() =>
            {
                Assert.That(eventCount, Is.EqualTo(1));
                Assert.That(marker, Is.EqualTo(1u));
                Assert.That(output2, Is.Not.EqualTo(output1));
            });
        }
    }

    [Test]
    public void Generate_AfterReseed_AllowedAndRaisesOnRotated()
    {
        using var service = BrngServiceFactory.CreateCtrService();
        var (key, seed) = CreatePair();
        using (key)
        using (seed)
        {
            var output = new byte[32];
            service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false);

            uint marker = 0;
            service.OnRotated += m => marker = m;

            var newSeedMaterial = new byte[32];
            RandomNumberGenerator.Fill(newSeedMaterial);
            using var newSeed = SecureCryptoKeyFactory.Create(newSeedMaterial);
            service.Reseed(newSeed);

            Assert.Multiple(() =>
            {
                Assert.That(marker, Is.EqualTo(1u));
                Assert.DoesNotThrow(() =>
                    service.Generate(key, newSeed, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false));
            });
        }
    }

    [Test]
    public void Generate_NewKeySeedPair_AllowedWithoutReseed()
    {
        using var service = BrngServiceFactory.CreateCtrService();
        var (key1, seed1) = CreatePair();
        using (key1)
        using (seed1)
        {
            var output = new byte[32];
            service.Generate(key1, seed1, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false);

            var (key2, seed2) = CreatePair();
            using (key2)
            using (seed2)
            {
                Assert.DoesNotThrow(() =>
                    service.Generate(key2, seed2, ReadOnlySpan<byte>.Empty, 1, output, autoRotate: false));
            }
        }
    }

    [Test]
    public void Generate_OutputMatchesDeterministicSequence()
    {
        using var service = BrngServiceFactory.CreateCtrService();
        var keyMaterial = new byte[32];
        var seedMaterial = new byte[32];
        RandomNumberGenerator.Fill(keyMaterial);
        RandomNumberGenerator.Fill(seedMaterial);
        using var key = SecureCryptoKeyFactory.Create(keyMaterial);
        using var seed = SecureCryptoKeyFactory.Create(seedMaterial);

        var first = new byte[32];
        var second = new byte[32];
        service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, first, autoRotate: true);
        service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, second, autoRotate: true);

        // Детерминизм: тот же вызов с той же парой на новом сервисе воспроизводит первый блок.
        using var service2 = BrngServiceFactory.CreateCtrService();
        var replay = new byte[32];
        service2.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, replay, autoRotate: false);
        Assert.That(replay, Is.EqualTo(first));

        Assert.That(second, Is.Not.EqualTo(first));
    }

    [Test]
    public void DisposedService_ThrowsObjectDisposedException()
    {
        var service = BrngServiceFactory.CreateCtrService();
        service.Dispose();
        var (key, seed) = CreatePair();
        using (key)
        using (seed)
        {
            Assert.Throws<ObjectDisposedException>(() =>
                service.Generate(key, seed, ReadOnlySpan<byte>.Empty, 1, new byte[32]));
        }
    }
}
