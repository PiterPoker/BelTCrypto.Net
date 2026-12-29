using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using System.Security.Cryptography;

namespace BelTCrypto.Tests;

/// <summary>
/// Сервис PRNG-HMAC: цепочка состояний между вызовами (п. 6.3 СТБ 34.101.47-2017),
/// Reseed с событием OnReseeded, паритет цепочки с прямыми вызовами Core.
/// </summary>
[TestFixture]
public class BrngHmacPrngCryptoServiceTests
{
    [Test]
    public void FirstGenerate_MatchesCoreBitwise()
    {
        IBrngHmacPrng core = BrngHmacPrngFactory.Create();
        using var service = BrngServiceFactory.CreateHmacPrngService();

        byte[] keyMaterial = new byte[32];
        byte[] seedMaterial = new byte[16];
        RandomNumberGenerator.Fill(keyMaterial);
        RandomNumberGenerator.Fill(seedMaterial);

        var expected = new byte[64];
        core.Generate(keyMaterial, seedMaterial, 2, expected);

        using var key = SecureCryptoKeyFactory.Create(keyMaterial);
        using var seed = SecureCryptoKeyFactory.Create(seedMaterial);
        var actual = new byte[64];
        service.Generate(key, seed, 2, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void Chain_SecondGenerate_UsesLastBlockOfFirstOutputAsSeed()
    {
        IBrngHmacPrng core = BrngHmacPrngFactory.Create();
        using var service = BrngServiceFactory.CreateHmacPrngService();

        byte[] keyMaterial = new byte[32];
        byte[] seedMaterial = new byte[16];
        RandomNumberGenerator.Fill(keyMaterial);
        RandomNumberGenerator.Fill(seedMaterial);

        // Эталонная цепочка через прямые вызовы Core.
        var first = new byte[64];
        core.Generate(keyMaterial, seedMaterial, 2, first);
        var secondExpected = new byte[32];
        core.Generate(keyMaterial, first[32..], 1, secondExpected);

        using var key = SecureCryptoKeyFactory.Create(keyMaterial);
        using var seed = SecureCryptoKeyFactory.Create(seedMaterial);
        var actualFirst = new byte[64];
        var actualSecond = new byte[32];
        service.Generate(key, seed, 2, actualFirst);
        service.Generate(key, seed, 1, actualSecond);

        Assert.Multiple(() =>
        {
            Assert.That(actualFirst, Is.EqualTo(first));
            Assert.That(actualSecond, Is.EqualTo(secondExpected));
        });
    }

    [Test]
    public void Reseed_UpdatesStateAndRaisesOnReseeded()
    {
        using var service = BrngServiceFactory.CreateHmacPrngService();

        byte[] keyMaterial = new byte[32];
        byte[] seedMaterial = new byte[16];
        RandomNumberGenerator.Fill(keyMaterial);
        RandomNumberGenerator.Fill(seedMaterial);
        using var key = SecureCryptoKeyFactory.Create(keyMaterial);
        using var seed = SecureCryptoKeyFactory.Create(seedMaterial);

        var output = new byte[32];
        service.Generate(key, seed, 1, output);

        uint marker = 0;
        int eventCount = 0;
        service.OnReseeded += m => { marker = m; eventCount++; };

        byte[] newSeedMaterial = new byte[16];
        RandomNumberGenerator.Fill(newSeedMaterial);
        using var newSeed = SecureCryptoKeyFactory.Create(newSeedMaterial);
        service.Reseed(newSeed);

        var afterReseed = new byte[32];
        service.Generate(key, seed, 1, afterReseed);

        Assert.Multiple(() =>
        {
            Assert.That(eventCount, Is.EqualTo(1));
            Assert.That(marker, Is.EqualTo(1u));
            Assert.That(afterReseed, Is.Not.EqualTo(output));
        });
    }

    [Test]
    public void Reseed_ThenGenerate_MatchesCoreBitwise()
    {
        IBrngHmacPrng core = BrngHmacPrngFactory.Create();
        using var service = BrngServiceFactory.CreateHmacPrngService();

        byte[] newSeedMaterial = new byte[16];
        RandomNumberGenerator.Fill(newSeedMaterial);
        byte[] keyMaterial = new byte[32];
        RandomNumberGenerator.Fill(keyMaterial);

        // Эталон: стан = последний блок Core.Generate(newSeed, пустая S, 1 слово);
        // генерация после Reseed идёт на ключе key со станом в роли синхропосылки.
        var expectedState = new byte[32];
        core.Generate(newSeedMaterial, ReadOnlySpan<byte>.Empty, 1, expectedState);
        var expected = new byte[32];
        core.Generate(keyMaterial, expectedState, 1, expected);

        using var key = SecureCryptoKeyFactory.Create(keyMaterial);
        using var seed = SecureCryptoKeyFactory.Create(new byte[16]);
        using var newSeed = SecureCryptoKeyFactory.Create(newSeedMaterial);

        service.Reseed(newSeed);
        var actual = new byte[32];
        service.Generate(key, seed, 1, actual);

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void DisposedService_ThrowsObjectDisposedException()
    {
        var service = BrngServiceFactory.CreateHmacPrngService();
        service.Dispose();

        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        using var seed = SecureCryptoKeyFactory.Create(new byte[16]);
        Assert.Throws<ObjectDisposedException>(() =>
            service.Generate(key, seed, 1, new byte[32]));
    }

    [Test]
    public void Dispose_ZerosInternalStateBuffer()
    {
        var service = BrngServiceFactory.CreateHmacPrngService();

        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        using var seed = SecureCryptoKeyFactory.Create(new byte[16]);
        service.Generate(key, seed, 1, new byte[32]);

        // Pinned-массив состояния заполнен после генерации.
        var field = typeof(BelTCrypto.Net.Services.BrngHmacPrngCryptoService)
            .GetField("_state", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        Assert.That(field, Is.Not.Null, "Поле _state не найдено рефлексией.");
        var state = (byte[])field!.GetValue(service)!;
        Assert.That(state.Any(b => b != 0), Is.True, "После Generate состояние должно быть заполнено.");

        service.Dispose();

        Assert.That(state.All(b => b == 0), Is.True, "Pinned-массив состояния PRNG-HMAC не обнулён при Dispose.");
    }
}
