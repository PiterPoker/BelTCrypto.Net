using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("ИЭЦП bign-ibs (СТБ 34.101.45-2013, Приложение В)")]
public class BignIdentitySignatureTests
{
    private const string Oid = "06092A7000020022651F51";
    private const string D = "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string Qx = "BD1A5650 179D79E0 3FCEE49D 4C2BD5DD F54CE46D 0CF11E4F F87BF7A8 90857FD0";
    private const string Qy = "7AC6A603 61E8C817 3491686D 461B2826 190C2EDA 5909054A 9AB84D2A B9D99A90";
    private const string Id = "B194BAC8 0A08F53B 366D008E 58";
    private const string H0 = "ABEF9725 D4C5A835 97A367D1 4494CC25 42F20F65 9DDFECC9 61A3EC55 0CBA8C75";
    private const string IdentitySignature = "E36B7F03 77AE4C52 4027C387 FADF1B20 CE72F153 0B71F2B5 FD3A8C58 4FE2E1AE D20082E3 0C8AF650 11F4FB54 649DFD3D";
    private const string E = "79628979 DF369BEB 94DEF329 9476AED4 14F39148 AA69E31A 7397E8AA 70578AB3";
    private const string Rx = "CCEEF1A3 13A40664 9D15DA0A 851D486A 695B641B 20611776 252FFDCE 39C71060";
    private const string Ry = "7C9EA1F3 3C23D20D FCB8485A 88BE6523 A28ECC32 15B47FA2 89D6C9BE 1CE837C0";
    private const string X9 = "5BE3D612 17B96181 FE6786AD 716B890B";
    private const string K9 = "C431B41B BE8E8022 88737ACF 45A29251 FC736A3C 6F478F77 A7ED271D 5EEDAA58";
    private const string S9 = "1697FE6A 073D3B28 C9D0DD83 2A169D7B 8D342FDC 47BC8AAE B6226448 956E22D6 CC73B62C B21B66E5 C8DE0A3E 234FB0C6";
    private const string X10 = "5BE3D612 17B96181 FE6786AD 716B890B 5CB0C0FF 33C356";
    private const string S10 = "31CBA14F C2D79AFC D8F50E29 F993FC2C B270BD0A 79D534B3 B1207914 00C8BB18 50AD6D3C 78047FCB 46F18608 AC7006AA";

    private BignCurveParameters _parameters = null!;
    private byte[] _q = null!;
    private byte[] _r = null!;
    private byte[] _e = null!;
    private byte[] _identitySignature = null!;

    [SetUp]
    public void SetUp()
    {
        _parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        _q = [.. BignHex.ToBytes(Qx), .. BignHex.ToBytes(Qy)];
        _r = [.. BignHex.ToBytes(Rx), .. BignHex.ToBytes(Ry)];
        _e = BignHex.ToBytes(E);
        _identitySignature = BignHex.ToBytes(IdentitySignature);
    }

    [Test]
    [Description("AC-1: Г.8 — точное извлечение e и R")]
    public void TryExtract_G8_MatchesStandard()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] e = new byte[32];
        byte[] r = new byte[64];

        bool valid = service.TryExtract(_parameters, BignHex.ToBytes(Id), _identitySignature, _q, e, r);

        Assert.Multiple(() =>
        {
            Assert.That(valid, Is.True);
            Assert.That(e, Is.EqualTo(_e));
            Assert.That(r, Is.EqualTo(_r));
        });
    }

    [Test]
    [Description("AC-2: Г.9 — точное совпадение 48 байт подписи")]
    public void Sign_G9_MatchesStandard()
    {
        byte[] k = BignHex.ToBytes(K9);
        var service = BignIdentitySignatureServiceFactory.Create(k.CopyTo);
        byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();

        service.Sign(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), _e, signature);

        Assert.Multiple(() =>
        {
            Assert.That(signature, Is.EqualTo(BignHex.ToBytes(S9)));
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), signature, _r, _q), Is.True);
        });
    }

    [Test]
    [Description("AC-3: Г.10 — проверка эталонной подписи")]
    public void Verify_G10_MatchesStandard()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10),
            BignHex.ToBytes(S10), _r, _q), Is.True);
    }

    [Test]
    [Description("AC-4/AC-5: подпись hbelt, объединение S || R и повторная проверка")]
    public void Hbelt_SignatureWithPublicKey_RoundTrip()
    {
        var service = BignIdentitySignatureServiceFactory.Create(BignHex.ToBytes(K9).CopyTo);
        byte[] signature = new byte[48];
        service.Sign(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), _e, signature);
        byte[] combined = [.. signature, .. _r];

        Assert.Multiple(() =>
        {
            Assert.That(combined, Has.Length.EqualTo(112));
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9),
                combined.AsSpan(..48), combined.AsSpan(48), _q), Is.True);
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9),
                combined.AsSpan(..48), combined.AsSpan(48), _q), Is.True);
        });
    }

    [Test]
    [Description("AC-6: hspec на curve256v1/curve384v1/curve512v1")]
    public void Hspec_AllCurves_RoundTrip()
    {
        foreach (BignNamedCurve curve in new[] { BignNamedCurve.Curve256V1, BignNamedCurve.Curve384V1, BignNamedCurve.Curve512V1 })
        {
            BignCurveParameters parameters = BignCurveParametersFactory.Get(curve);
            int n = parameters.OperandBytes;
            byte[] d = new byte[n];
            byte[] e = new byte[n];
            byte[] h0 = new byte[n];
            byte[] h = new byte[n];
            byte[] q = new byte[2 * n];
            byte[] r = new byte[2 * n];
            byte[] identitySignature = new byte[3 * n / 2];
            byte[] signature = new byte[3 * n / 2];
            d[0] = 5;
            for (int i = 0; i < n; i++)
            {
                h0[i] = (byte)(i + 1);
                h[i] = (byte)(255 - i);
            }
            BignKeyServiceFactory.Create().ComputePublicKey(parameters, d, q);
            var signer = BignSignatureServiceFactory.Create();
            signer.SignHash(parameters, BignHex.ToBytes(Oid), h0, d, default, identitySignature);
            var service = BignIdentitySignatureServiceFactory.Create();

            bool extracted = service.TryExtractHash(parameters, BignHex.ToBytes(Oid), h0,
                identitySignature, q, e, r);
            service.SignHash(parameters, BignHex.ToBytes(Oid), h0, h, e, default, signature);
            bool verified = service.VerifyHash(parameters, BignHex.ToBytes(Oid), h0, h, signature, r, q);

            Assert.Multiple(() =>
            {
                Assert.That(extracted, Is.True, curve.ToString());
                Assert.That(verified, Is.True, curve.ToString());
                Assert.That(signature, Has.Length.EqualTo(3 * n / 2));
            });
        }
    }

    [Test]
    [Description("AC-7: детерминированный режим воспроизводим и не вызывает RNG")]
    public void SignDeterministic_RepeatsWithoutRandomSource()
    {
        bool called = false;
        var service = BignIdentitySignatureServiceFactory.Create(_ => called = true);
        byte[] first = new byte[48];
        byte[] second = new byte[48];

        service.SignDeterministic(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), _e, default, first);
        service.SignDeterministic(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), _e, default, second);

        Assert.Multiple(() =>
        {
            Assert.That(first, Is.EqualTo(second));
            Assert.That(called, Is.False);
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X9), first, _r, _q), Is.True);
        });
    }

    [Test]
    [Description("AC-8: нулевой e и e=q отклоняются, выход очищается")]
    public void Sign_InvalidPrivateKey_ThrowsAndClearsOutput()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        foreach (byte[] e in new[] { new byte[32], _parameters.Q.ToArray() })
        {
            byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();
            Assert.Throws<ArgumentException>(() => service.SignHash(_parameters, BignHex.ToBytes(Oid),
                BignHex.ToBytes(H0), new byte[32], e, default, signature));
            Assert.That(signature, Is.All.Zero);
        }
    }

    [Test]
    [Description("AC-9: недопустимый или отказавший источник k отклоняется")]
    public void Sign_InvalidRandomSource_ThrowsAndClearsOutput()
    {
        foreach (var service in new[]
        {
            BignIdentitySignatureServiceFactory.Create(static output => output.Clear()),
            BignIdentitySignatureServiceFactory.Create(static _ => throw new InvalidOperationException())
        })
        {
            byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();
            Assert.Throws<CryptographicException>(() => service.Sign(_parameters,
                BignHex.ToBytes(Id), BignHex.ToBytes(X9), _e, signature));
            Assert.That(signature, Is.All.Zero);
        }
    }

    [Test]
    [Description("AC-10: неверная длина подписи отклоняется и выходы извлечения очищены")]
    public void InvalidSignatureLength_Rejected()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] e = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        byte[] r = Enumerable.Repeat((byte)0xA5, 64).ToArray();

        bool extracted = service.TryExtract(_parameters, BignHex.ToBytes(Id), new byte[47], _q, e, r);
        bool verified = service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10), new byte[49], _r, _q);

        Assert.Multiple(() =>
        {
            Assert.That(extracted, Is.False);
            Assert.That(verified, Is.False);
            Assert.That(e, Is.All.Zero);
            Assert.That(r, Is.All.Zero);
        });
    }

    [Test]
    [Description("AC-11: S1>=q отклоняется; S1=0 доходит до криптографической проверки")]
    public void SignatureS1Range_Validated()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        foreach (byte[] s1 in new[] { _parameters.Q.ToArray(), Increment(_parameters.Q.ToArray()) })
        {
            byte[] signature = [.. new byte[16], .. s1];
            byte[] e = new byte[32];
            byte[] r = new byte[64];
            Assert.Multiple(() =>
            {
                Assert.That(service.TryExtract(_parameters, BignHex.ToBytes(Id), signature, _q, e, r), Is.False);
                Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10), signature, _r, _q), Is.False);
                Assert.That(e, Is.All.Zero);
                Assert.That(r, Is.All.Zero);
            });
        }

        byte[] zeroS1 = [.. BignHex.ToBytes(S10)[..16], .. new byte[32]];
        Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10), zeroS1, _r, _q), Is.False);
    }

    [Test]
    [Description("AC-12: повреждённая подпись Id не выдаёт ключи")]
    public void TryExtract_TamperedSignature_ClearsOutputs()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] signature = _identitySignature.ToArray();
        signature[0] ^= 1;
        byte[] e = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        byte[] r = Enumerable.Repeat((byte)0xA5, 64).ToArray();

        Assert.That(service.TryExtract(_parameters, BignHex.ToBytes(Id), signature, _q, e, r), Is.False);
        Assert.Multiple(() =>
        {
            Assert.That(e, Is.All.Zero);
            Assert.That(r, Is.All.Zero);
        });
    }

    [Test]
    [Description("AC-13: недействительные Q и R отклоняются")]
    public void InvalidPublicKeys_Rejected()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] invalid = new byte[64];
        byte[] e = new byte[32];
        byte[] r = new byte[64];

        Assert.Multiple(() =>
        {
            Assert.That(service.TryExtract(_parameters, BignHex.ToBytes(Id), _identitySignature, invalid, e, r), Is.False);
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10), BignHex.ToBytes(S10), invalid, _q), Is.False);
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(Id), BignHex.ToBytes(X10), BignHex.ToBytes(S10), _r, invalid), Is.False);
        });
    }

    [Test]
    [Description("AC-15: изменение связанных данных приводит к НЕТ")]
    public void Verify_TamperedInputs_ReturnsFalse()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] id = BignHex.ToBytes(Id);
        byte[] message = BignHex.ToBytes(X10);
        byte[] signature = BignHex.ToBytes(S10);
        byte[] r = _r.ToArray();
        byte[] q = _q.ToArray();

        Assert.Multiple(() =>
        {
            signature[0] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
            signature[0] ^= 1;
            signature[20] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
            signature[20] ^= 1;
            id[0] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
            id[0] ^= 1;
            message[0] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
            message[0] ^= 1;
            r[0] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
            r[0] ^= 1;
            q[0] ^= 1;
            Assert.That(service.Verify(_parameters, id, message, signature, r, q), Is.False);
        });
    }

    [Test]
    [Description("AC-15: другой корректный OID(h) не принимается; некорректный DER отклоняется")]
    public void Verify_DifferentOid_ReturnsFalse_AndInvalidOidThrows()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] otherOid = BignHex.ToBytes("06092A7000020022651F52");
        Assert.Multiple(() =>
        {
            Assert.That(service.VerifyHash(_parameters, otherOid, BignHex.ToBytes(H0),
                BignHex.ToBytes("3A443648 6039352C BE3370D7 A899F5FA DB5E583D B8A49FB2 7DCC588F 32D6F344"),
                BignHex.ToBytes(S10), _r, _q), Is.False);
            Assert.Throws<ArgumentException>(() => service.VerifyHash(_parameters, new byte[] { 0x06 },
                BignHex.ToBytes(H0), new byte[32], BignHex.ToBytes(S10), _r, _q));
        });
    }

    [Test]
    [Description("AC-16: пустые Id и X допустимы")]
    public void EmptyIdAndMessage_RoundTrip()
    {
        var service = BignIdentitySignatureServiceFactory.Create();
        byte[] emptyH = new byte[32];
        BelTHashFactory.Create().ComputeHash(ReadOnlySpan<byte>.Empty, emptyH);
        byte[] identitySignature = new byte[48];
        BignSignatureServiceFactory.Create().SignHash(_parameters, BignHex.ToBytes(Oid), emptyH,
            BignHex.ToBytes(D), default, identitySignature);
        byte[] e = new byte[32];
        byte[] r = new byte[64];
        byte[] signature = new byte[48];

        bool extracted = service.TryExtractHash(_parameters, BignHex.ToBytes(Oid), emptyH,
            identitySignature, _q, e, r);
        service.SignHash(_parameters, BignHex.ToBytes(Oid), emptyH, emptyH, e, default, signature);

        Assert.Multiple(() =>
        {
            Assert.That(extracted, Is.True);
            Assert.That(service.VerifyHash(_parameters, BignHex.ToBytes(Oid), emptyH, emptyH, signature, r, _q), Is.True);
            Assert.That(service.Verify(_parameters, default, default, signature, r, _q), Is.True);
        });
    }

    [Test]
    [Description("AC-17: входные данные не изменяются")]
    public void Sign_DoesNotChangeInputs()
    {
        var service = BignIdentitySignatureServiceFactory.Create(BignHex.ToBytes(K9).CopyTo);
        byte[] id = BignHex.ToBytes(Id);
        byte[] message = BignHex.ToBytes(X9);
        byte[] e = _e.ToArray();
        byte[] idCopy = id.ToArray();
        byte[] messageCopy = message.ToArray();
        byte[] eCopy = e.ToArray();

        service.Sign(_parameters, id, message, e, new byte[48]);

        Assert.Multiple(() =>
        {
            Assert.That(id, Is.EqualTo(idCopy));
            Assert.That(message, Is.EqualTo(messageCopy));
            Assert.That(e, Is.EqualTo(eCopy));
        });
    }

    private static byte[] Increment(byte[] value)
    {
        byte[] result = (byte[])value.Clone();
        for (int i = 0; i < result.Length; i++)
        {
            if (++result[i] != 0)
                break;
        }
        return result;
    }
}
