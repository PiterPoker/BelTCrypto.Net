using System.Numerics;
using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("ЭЦП bign-sign / bign-verify (СТБ 34.101.45-2013, п. 7.1)")]
public class BignSignatureServiceTests
{
    private const string Oid = "06092A7000020022651F51";
    private const string D = "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string Qx = "BD1A5650 179D79E0 3FCEE49D 4C2BD5DD F54CE46D 0CF11E4F F87BF7A8 90857FD0";
    private const string Qy = "7AC6A603 61E8C817 3491686D 461B2826 190C2EDA 5909054A 9AB84D2A B9D99A90";
    private const string X13 = "B194BAC8 0A08F53B 366D008E 58";
    private const string X48 = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D 5BE3D612 17B96181 FE6786AD 716B890B";
    private const string H13 = "ABEF9725 D4C5A835 97A367D1 4494CC25 42F20F65 9DDFECC9 61A3EC55 0CBA8C75";
    private const string H48 = "9D02EE44 6FB6A29F E5C982D4 B13AF9D3 E90861BC 4CEF27CF 306BFB0B 174A154A";
    private const string K2 = "4C0E74B2 CD5811AD 21F23DE7 E0FA742C 3ED6EC48 3C461CE1 5C33A77A A308B7D2";
    private const string S2 = "E36B7F03 77AE4C52 4027C387 FADF1B20 CE72F153 0B71F2B5 FD3A8C58 4FE2E1AE D20082E3 0C8AF650 11F4FB54 649DFD3D";
    private const string S3 = "47A63C8B 9C936E94 B5FAB3D9 CBD78366 290F3210 E163EEC8 DB4E921E 8479D413 8F112CC2 3E6DCE65 EC5FF21D F4231C28";
    private const string G6K = "829614D8 411DBBC4 E1F2471A 40045864 40FD8C95 53FAB6A1 A45CE417 AE97111E";
    private const string G7K = "7ADC8713 283EBFA5 47A2AD9C DFB245AE 0F7B968D F0F91CB7 85D1F932 A3583107";
    private const string G7T = "BE329713 43FC9A48 A02A885F 194B09A1 7ECDA4D0 1544AF";

    private BignCurveParameters _parameters = null!;
    private byte[] _d = null!;
    private byte[] _q = null!;

    [SetUp]
    public void SetUp()
    {
        _parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        _d = BignHex.ToBytes(D);
        _q = [.. BignHex.ToBytes(Qx), .. BignHex.ToBytes(Qy)];
    }

    [Test]
    [Description("AC-1/AC-2: Г.2 — точное совпадение 48 байт подписи bign-with-hspec")]
    public void Sign_G2_MatchesStandard()
    {
        byte[] k = BignHex.ToBytes(K2);
        var service = BignSignatureServiceFactory.Create(k.CopyTo);
        byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();

        service.Sign(_parameters, BignHex.ToBytes(X13), _d, signature);

        Assert.Multiple(() =>
        {
            Assert.That(signature, Is.EqualTo(BignHex.ToBytes(S2)));
            Assert.That(service.Verify(_parameters, BignHex.ToBytes(X13), signature, _q), Is.True);
        });
    }

    [Test]
    [Description("AC-2: Г.3 — проверка эталонной подписи bign-with-hbelt")]
    public void Verify_G3_MatchesStandard()
    {
        var service = BignSignatureServiceFactory.Create();
        Assert.That(service.Verify(_parameters, BignHex.ToBytes(X48), BignHex.ToBytes(S3), _q), Is.True);
    }

    [Test]
    [Description("AC-3: k, восстановленный из детерминированной подписи, совпадает с Г.7")]
    public void SignDeterministic_G7_UsesExpectedNonce()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] signature = new byte[48];

        service.SignDeterministic(_parameters, BignHex.ToBytes(X48), _d, BignHex.ToBytes(G7T), signature);

        Assert.That(RecoverNonce(signature, BignHex.ToBytes(H48)), Is.EqualTo(BignHex.ToBytes(G7K)));
    }

    [Test]
    [Description("AC-3: k, восстановленный из подписи, совпадает с Г.6")]
    public void SignDeterministic_G6_UsesExpectedNonce()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] signature = new byte[48];
        service.SignHash(_parameters, BignHex.ToBytes(Oid), BignHex.ToBytes(H13), _d, default, signature);

        Assert.That(RecoverNonce(signature, BignHex.ToBytes(H13)), Is.EqualTo(BignHex.ToBytes(G6K)));
    }

    [Test]
    [Description("AC-5: круговые проверки hspec на curve384v1/curve512v1")]
    public void SignHash_LargerCurves_RoundTrip()
    {
        foreach (BignNamedCurve curve in new[] { BignNamedCurve.Curve384V1, BignNamedCurve.Curve512V1 })
        {
            var parameters = BignCurveParametersFactory.Get(curve);
            int n = parameters.OperandBytes;
            byte[] d = new byte[n];
            byte[] h = new byte[n];
            byte[] q = new byte[2 * n];
            byte[] signature = new byte[n + n / 2];
            d[0] = 7;
            for (int i = 0; i < n; i++) h[i] = (byte)(i + 1);
            BignKeyServiceFactory.Create().ComputePublicKey(parameters, d, q);
            var service = BignSignatureServiceFactory.Create();

            service.SignHash(parameters, BignHex.ToBytes(Oid), h, d, default, signature);

            Assert.That(service.VerifyHash(parameters, BignHex.ToBytes(Oid), h, signature, q), Is.True, curve.ToString());
        }
    }

    [Test]
    [Description("AC-7/AC-13: невалидный d отклоняется и выходной буфер очищается")]
    public void Sign_InvalidPrivateKey_ThrowsAndClearsOutput()
    {
        var service = BignSignatureServiceFactory.Create();
        foreach (byte[] d in new[] { new byte[32], _parameters.Q.ToArray() })
        {
            byte[] signature = Enumerable.Repeat((byte)0xA5, 48).ToArray();
            Assert.Throws<ArgumentException>(() => service.SignHash(_parameters, BignHex.ToBytes(Oid), BignHex.ToBytes(H13), d, default, signature));
            Assert.That(signature, Is.All.Zero);
        }
    }

    [Test]
    [Description("AC-6: источник случайности, выдающий только нули, отклоняется")]
    public void Sign_RandomSourceRejectsInvalidNonce()
    {
        var service = BignSignatureServiceFactory.Create(static destination => destination.Clear());
        Assert.Throws<CryptographicException>(() => service.Sign(_parameters, BignHex.ToBytes(X13), _d, new byte[48]));
    }

    [Test]
    [Description("AC-8/AC-9: неверная длина, S1=q и S1>q отклоняются, S1=0 проходит начальную проверку")]
    public void Verify_InvalidLengthAndS1_ReturnsFalse()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] valid = BignHex.ToBytes(S3);
        byte[] message = BignHex.ToBytes(X48);
        Assert.That(service.Verify(_parameters, message, valid[..47], _q), Is.False);

        foreach (byte[] s1 in new[] { _parameters.Q.ToArray(), AddOne(_parameters.Q.ToArray()) })
        {
            byte[] signature = valid.ToArray();
            s1.CopyTo(signature, 16);
            Assert.That(service.Verify(_parameters, message, signature, _q), Is.False);
        }

        byte[] zeroS1 = valid.ToArray();
        zeroS1.AsSpan(16).Clear();
        Assert.That(service.Verify(_parameters, message, zeroS1, _q), Is.False);
    }

    [Test]
    [Description("AC-10/AC-11: изменённые S0, S1, сообщение, Q и OID отклоняются")]
    public void Verify_ModifiedInputs_ReturnsFalse()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] signature = BignHex.ToBytes(S3);
        byte[] message = BignHex.ToBytes(X48);
        byte[] h = BignHex.ToBytes(H48);

        foreach (int index in new[] { 0, 16 })
        {
            byte[] changed = signature.ToArray();
            changed[index] ^= 1;
            Assert.That(service.Verify(_parameters, message, changed, _q), Is.False);
        }

        byte[] changedMessage = message.ToArray();
        changedMessage[0] ^= 1;
        byte[] changedQ = _q.ToArray();
        changedQ[0] ^= 1;
        byte[] otherOid = BignOidCodecFactory.Create().Encode("1.2.3.4");
        Assert.Multiple(() =>
        {
            Assert.That(service.Verify(_parameters, changedMessage, signature, _q), Is.False);
            Assert.That(service.Verify(_parameters, message, signature, changedQ), Is.False);
            Assert.That(service.VerifyHash(_parameters, otherOid, h, signature, _q), Is.False);
            Assert.Throws<ArgumentException>(() => service.VerifyHash(_parameters, new byte[] { 1, 2 }, h, signature, _q));
        });
    }

    [Test]
    [Description("AC-12: восстановленная точка R=O отклоняется")]
    public void Verify_Infinity_ReturnsFalse()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] h = BignHex.ToBytes(H13);
        BigInteger q = FromLe(_parameters.Q);
        BigInteger d = FromLe(_d);
        BigInteger s1 = Mod(-FromLe(h) - (BigInteger.One << 128) * d, q);
        byte[] signature = new byte[48];
        ToLe(s1, signature.AsSpan(16));

        Assert.That(service.VerifyHash(_parameters, BignHex.ToBytes(Oid), h, signature, _q), Is.False);
    }

    [Test]
    [Description("AC-15: пустое сообщение поддерживается")]
    public void EmptyMessage_RoundTrip()
    {
        var service = BignSignatureServiceFactory.Create();
        byte[] signature = new byte[48];
        service.SignDeterministic(_parameters, default, _d, default, signature);
        Assert.That(service.Verify(_parameters, default, signature, _q), Is.True);
    }

    private byte[] RecoverNonce(byte[] signature, byte[] h)
    {
        BigInteger k = Mod(FromLe(signature.AsSpan(16)) + FromLe(h) +
            (FromLe(signature.AsSpan(0, 16)) + (BigInteger.One << 128)) * FromLe(_d), FromLe(_parameters.Q));
        byte[] result = new byte[32];
        ToLe(k, result);
        return result;
    }

    private static BigInteger FromLe(ReadOnlySpan<byte> value) => new(value, true, false);
    private static BigInteger Mod(BigInteger value, BigInteger q) => ((value % q) + q) % q;
    private static void ToLe(BigInteger value, Span<byte> output)
    {
        output.Clear();
        value.TryWriteBytes(output, out _, true, false);
    }
    private static byte[] AddOne(byte[] value)
    {
        BigInteger number = FromLe(value) + 1;
        byte[] result = new byte[value.Length];
        ToLe(number, result);
        return result;
    }
}
