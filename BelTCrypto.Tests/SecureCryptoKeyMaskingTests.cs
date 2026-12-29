using BelTCrypto.Net;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;
using System.Reflection;
using System.Security.Cryptography;

namespace BelTCrypto.Tests;

/// <summary>
/// Криптогигиена хранения ключа SecureCryptoKey (AC-7): XOR-маска в pinned-массиве,
/// переменная длина ключевого материала, обнуление и ObjectDisposedException после Dispose.
/// </summary>
[TestFixture]
public class SecureCryptoKeyMaskingTests
{
    [Test]
    public void Create_VariableLengthKey_Succeeds()
    {
        // После снятия 32-байтного ограничения ключи brng переменной длины допустимы.
        for (int length = 0; length <= 300; length += 60)
        {
            var material = new byte[length];
            RandomNumberGenerator.Fill(material);
            using var key = SecureCryptoKeyFactory.Create(material);
            Assert.Multiple(() =>
            {
                Assert.That(key.Length, Is.EqualTo(length));
                var unmasked = new byte[length];
                key.UnmaskInto(unmasked);
                Assert.That(unmasked, Is.EqualTo(material));
                CryptographicOperations.ZeroMemory(unmasked);
            });
        }
    }

    [Test]
    public void MaskedPinnedArray_DoesNotContainPlaintextKey()
    {
        var material = new byte[32];
        RandomNumberGenerator.Fill(material);
        using var key = (SecureCryptoKey)SecureCryptoKeyFactory.Create(material);

        FieldInfo? field = typeof(SecureCryptoKey).GetField("_maskedKey", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.That(field, Is.Not.Null, "Поле _maskedKey не найдено рефлексией.");
        var masked = (byte[])field!.GetValue(key)!;

        Assert.Multiple(() =>
        {
            // Маскированный массив не совпадает с открытым ключом (маска ненулевая).
            Assert.That(masked, Is.Not.EqualTo(material));
            // Размаскировка возвращает исходный материал — хранение корректно.
            var unmasked = new byte[32];
            key.UnmaskInto(unmasked);
            Assert.That(unmasked, Is.EqualTo(material));
            CryptographicOperations.ZeroMemory(unmasked);
        });
    }

    [Test]
    public void UnmaskInto_WrongBufferSize_Throws()
    {
        using var key = SecureCryptoKeyFactory.Create(new byte[32]);
        Assert.Throws<ArgumentException>(() => key.UnmaskInto(new byte[16]));
    }

    [Test]
    public void UseKey_ExposesOriginalKeyInDelegate()
    {
        var material = new byte[48]; // произвольная (не belt) длина
        RandomNumberGenerator.Fill(material);
        using var key = SecureCryptoKeyFactory.Create(material);

        byte[] observed = new byte[48];
        key.UseKey(raw => raw.CopyTo(observed));

        Assert.That(observed, Is.EqualTo(material));
    }

    [Test]
    public void Dispose_ZerosMaskedBuffers_AndThrowsOnUse()
    {
        var key = (SecureCryptoKey)SecureCryptoKeyFactory.Create(new byte[32]);
        FieldInfo maskedField = typeof(SecureCryptoKey).GetField("_maskedKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        FieldInfo maskField = typeof(SecureCryptoKey).GetField("_mask", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var masked = (byte[])maskedField.GetValue(key)!;
        var mask = (byte[])maskField.GetValue(key)!;

        bool hadNonZero = masked.Any(b => b != 0) && mask.Any(b => b != 0);

        key.Dispose();

        Assert.Multiple(() =>
        {
            Assert.That(hadNonZero, Is.True, "До Dispose буферы должны содержать маскированный материал.");
            Assert.That(masked.All(b => b == 0), Is.True, "Pinned-массив ключа не обнулён.");
            Assert.That(mask.All(b => b == 0), Is.True, "Pinned-массив маски не обнулён.");
            Assert.Throws<ObjectDisposedException>(() => key.UnmaskInto(new byte[32]));
            Assert.Throws<ObjectDisposedException>(() => key.UseKey(_ => { }));
        });
    }
}
