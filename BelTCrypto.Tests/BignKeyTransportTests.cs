using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Транспорт ключа bign-keytransport (СТБ 34.101.45-2013, п. 7.2)")]
public class BignKeyTransportTests
{
    private const string D = "1F66B5B8 4B733967 4533F032 9C74F218 34281FED 0732429E 0C79235F C273E269";
    private const string Q = "BD1A5650 179D79E0 3FCEE49D 4C2BD5DD F54CE46D 0CF11E4F F87BF7A8 90857FD0 7AC6A603 61E8C817 3491686D 461B2826 190C2EDA 5909054A 9AB84D2A B9D99A90";
    private const string X18 = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504";
    private const string X32 = "B194BAC8 0A08F53B 366D008E 584A5DE4 8504FA9D 1BB6C7AC 252E72C2 02FDCE0D";
    private const string I4 = "5BE3D612 17B96181 FE6786AD 716B890B";
    private const string K4 = "0F51D913 47617C20 BD4AB07A EF4F26A1 AD1362A8 F9A3D42F BE1B8E6F 1C88AAD5";
    private const string Y4 = "9B4EA669 DABDF100 A7D4B6E6 EB76EE52 51912531 F426750A AC8A9DBB 51C54D8D EB9289B5 0A46952D 0531861E 45A8814B 008FDC65 DE9FF1FA 2A1F16B6 A280E957 A814";
    private const string Y5 = "4856093A 0F6C1301 5FC8E15F 1B23A762 02D2F4BA 6E5EC52B 78658477 F6486DE6 87AFAEEA 0EF7BC13 26A7DCE7 A10BA10E 3F91C012 6044B222 67BF30BD 6F1DA29E 0647CF39 C1D59A56 BB0194E0 F4F8A2BB";
    private const string I5 = "E12BDC1A E28257EC 703FCCF0 95EE8DF1";

    private BignCurveParameters _parameters = null!;
    private byte[] _d = null!;
    private byte[] _q = null!;

    [SetUp]
    public void SetUp()
    {
        _parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
        _d = BignHex.ToBytes(D);
        _q = BignHex.ToBytes(Q);
    }

    [Test]
    [Description("AC-1/AC-3: Г.4 — точный токен для 18-байтового X и успешный разбор")]
    public void Wrap_G4_MatchesStandardAndUnwraps()
    {
        byte[] k = BignHex.ToBytes(K4);
        var transport = BignKeyTransportFactory.Create(k.CopyTo);
        byte[] token = Enumerable.Repeat((byte)0xA5, 66).ToArray();
        byte[] restored = new byte[18];

        transport.Wrap(_parameters, BignHex.ToBytes(X18), BignHex.ToBytes(I4), _q, token);
        bool valid = transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I4), _d, restored);

        Assert.Multiple(() =>
        {
            Assert.That(token, Is.EqualTo(BignHex.ToBytes(Y4)));
            Assert.That(valid, Is.True);
            Assert.That(restored, Is.EqualTo(BignHex.ToBytes(X18)));
        });
    }

    [Test]
    [Description("AC-2/AC-14: Г.5 — опубликованный токен разбирается повторно без изменений")]
    public void Unwrap_G5_MatchesStandardAndIsRepeatable()
    {
        var transport = BignKeyTransportFactory.Create();
        byte[] token = BignHex.ToBytes(Y5);
        byte[] originalToken = token.ToArray();
        byte[] restored = new byte[32];

        Assert.That(transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I5), _d, restored), Is.True);
        Assert.That(restored, Is.EqualTo(BignHex.ToBytes(X32)));
        Array.Clear(restored);
        Assert.That(transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I5), _d, restored), Is.True);
        Assert.Multiple(() =>
        {
            Assert.That(restored, Is.EqualTo(BignHex.ToBytes(X32)));
            Assert.That(token, Is.EqualTo(originalToken));
        });
    }

    [Test]
    [Description("AC-4: круговой транспорт X длиной 16/32/47 байт на всех кривых")]
    public void RoundTrip_AllCurvesAndLengths()
    {
        foreach (BignNamedCurve curve in new[] { BignNamedCurve.Curve256V1, BignNamedCurve.Curve384V1, BignNamedCurve.Curve512V1 })
        {
            var parameters = BignCurveParametersFactory.Get(curve);
            int n = parameters.OperandBytes;
            byte[] d = new byte[n];
            byte[] q = new byte[2 * n];
            byte[] header = new byte[16];
            d[0] = 11;
            for (int i = 0; i < header.Length; i++) header[i] = (byte)(i + 1);
            BignKeyServiceFactory.Create().ComputePublicKey(parameters, d, q);
            var transport = BignKeyTransportFactory.Create();

            foreach (int length in new[] { 16, 32, 47 })
            {
                byte[] x = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
                byte[] token = new byte[n + length + 16];
                byte[] restored = new byte[length];
                transport.Wrap(parameters, x, header, q, token);
                Assert.That(transport.TryUnwrap(parameters, token, header, d, restored), Is.True, $"{curve}, len={length}");
                Assert.That(restored, Is.EqualTo(x));
            }
        }
    }

    [Test]
    [Description("AC-5/AC-6: короткий X, неверный header и невалидный Q отклоняются")]
    public void Wrap_InvalidInputs_Throws()
    {
        var transport = BignKeyTransportFactory.Create();
        byte[] token = new byte[64];
        byte[] q = _q.ToArray();
        q[0] ^= 1;
        Assert.Multiple(() =>
        {
            Assert.Throws<ArgumentException>(() => transport.Wrap(_parameters, new byte[15], new byte[16], _q, token));
            Assert.Throws<ArgumentException>(() => transport.Wrap(_parameters, new byte[16], new byte[15], _q, token));
            Assert.Throws<ArgumentException>(() => transport.Wrap(_parameters, new byte[16], new byte[16], q, token));
        });
    }

    [Test]
    [Description("AC-7/AC-8: невалидный d и короткий токен отклоняются без утечки X")]
    public void Unwrap_InvalidPrivateKeyAndShortToken_ReturnsFalseAndClears()
    {
        var transport = BignKeyTransportFactory.Create();
        byte[] token = BignHex.ToBytes(Y4);
        foreach (byte[] d in new[] { new byte[32], _parameters.Q.ToArray() })
        {
            byte[] restored = Enumerable.Repeat((byte)0xA5, 18).ToArray();
            Assert.That(transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I4), d, restored), Is.False);
            Assert.That(restored, Is.All.Zero);
        }

        Assert.That(transport.TryUnwrap(_parameters, new byte[32], new byte[16], _d, Span<byte>.Empty), Is.False);
    }

    [Test]
    [Description("AC-9/AC-10: x_R>=p и отсутствие точки отклоняются")]
    public void Unwrap_InvalidPoint_ReturnsFalseAndClears()
    {
        var transport = BignKeyTransportFactory.Create();
        byte[] token = BignHex.ToBytes(Y4);
        byte[] restored = Enumerable.Repeat((byte)0xA5, 18).ToArray();
        _parameters.P.CopyTo(token);
        Assert.That(transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I4), _d, restored), Is.False);
        Assert.That(restored, Is.All.Zero);

        token = BignHex.ToBytes(Y4);
        restored.AsSpan().Fill(0xA5);
        for (int candidate = 0; candidate < 256; candidate++)
        {
            token[0] = (byte)candidate;
            token.AsSpan(1, 31).Clear();
            if (!transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I4), _d, restored))
            {
                if (restored.All(value => value == 0))
                    break;
            }
        }
        Assert.That(restored, Is.All.Zero);
    }

    [Test]
    [Description("AC-11: повреждения Y0/Y1 и неверный I не раскрывают частичный X")]
    public void Unwrap_TamperingAndWrongHeader_ReturnFalseAndClear()
    {
        var transport = BignKeyTransportFactory.Create();
        foreach (int index in new[] { 0, 40 })
        {
            byte[] token = BignHex.ToBytes(Y4);
            token[index] ^= 1;
            byte[] restored = Enumerable.Repeat((byte)0xA5, 18).ToArray();
            Assert.That(transport.TryUnwrap(_parameters, token, BignHex.ToBytes(I4), _d, restored), Is.False);
            Assert.That(restored, Is.All.Zero);
        }

        byte[] wrongHeader = BignHex.ToBytes(I4);
        wrongHeader[0] ^= 1;
        byte[] output = Enumerable.Repeat((byte)0xA5, 18).ToArray();
        Assert.That(transport.TryUnwrap(_parameters, BignHex.ToBytes(Y4), wrongHeader, _d, output), Is.False);
        Assert.That(output, Is.All.Zero);
    }

    [Test]
    [Description("QA: при ошибках валидации выходные секретные буферы должны очищаться")]
    public void OutputBuffers_ValidationFailures_AreCleared()
    {
        var transport = BignKeyTransportFactory.Create();
        byte[] invalidQ = _q.ToArray();
        invalidQ[0] ^= 1;
        byte[] token = Enumerable.Repeat((byte)0xA5, 64).ToArray();
        Assert.Throws<ArgumentException>(() => transport.Wrap(_parameters, new byte[16], new byte[16], invalidQ, token));
        Assert.That(token, Is.All.Zero);

        byte[] validToken = BignHex.ToBytes(Y4);
        byte[] restored = Enumerable.Repeat((byte)0xA5, 18).ToArray();
        byte[] wrongHeader = new byte[15];
        Assert.Throws<ArgumentException>(() => transport.TryUnwrap(_parameters, validToken, wrongHeader, _d, restored));
        Assert.That(restored, Is.All.Zero);
    }

    [Test]
    [Description("TRANS-003: недопустимый источник k отклоняется")]
    public void Wrap_InvalidRandomSource_Throws()
    {
        var transport = BignKeyTransportFactory.Create(static output => output.Clear());
        Assert.Throws<CryptographicException>(() => transport.Wrap(_parameters, new byte[16], new byte[16], _q, new byte[64]));
    }
}
