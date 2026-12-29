using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Factories;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Tests;

/// <summary>
/// Сервисы OTP: окна синхронизации HOTP/TOTP, защита от replay, односторонний OCRA (AC-8),
/// паритет генерации с Core (AC-6).
/// </summary>
[TestFixture]
public class OtpServicesIntegrationTests
{
    private const string KeyHex = "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6";
    private static byte[] KeyBytes() => Convert.FromHexString(KeyHex);

    // ---------- HOTP ----------

    [Test]
    public void Hotp_Generate_MatchesCoreBitwise()
    {
        IOtpHotp core = OtpHotpFactory.Create();
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();

        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        for (ulong counter = 1; counter <= 5; counter++)
        {
            string expected = core.GenerateHotp(KeyBytes(), counter, 6);
            string actual = service.Generate(key, counter, 6);
            Assert.That(actual, Is.EqualTo(expected), $"Паритет нарушен для счётчика {counter}");
        }
    }

    [Test]
    public void Hotp_Verify_WithinSyncWindow_AcceptsAndShiftsCounter()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();

        // Клиент опережает сервер на 2 значения счётчика.
        string password = service.Generate(key, 3, 6);
        Assert.That(service.Verify(key, password, syncWindow: 5), Is.True);

        // Счётчик сервера переместился: следующий пароль для C=4 принимается с окном 1.
        string next = service.Generate(key, 4, 6);
        Assert.That(service.Verify(key, next, syncWindow: 1), Is.True);
    }

    [Test]
    public void Hotp_Verify_OutsideWindow_RejectedAndCounterUnchanged()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();

        string password = service.Generate(key, 10, 6);
        Assert.That(service.Verify(key, password, syncWindow: 3), Is.False);

        // Состояние не изменилось: пароль для C=1 принимается с окном 1.
        string first = service.Generate(key, 1, 6);
        Assert.That(service.Verify(key, first, syncWindow: 1), Is.True);
    }

    [Test]
    public void Hotp_Verify_ReplayRejected()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();

        string password = service.Generate(key, 2, 6);
        Assert.That(service.Verify(key, password, syncWindow: 5), Is.True);

        // Повторное предъявление того же пароля (значение ≤ C_server) отклоняется.
        Assert.That(service.Verify(key, password, syncWindow: 5), Is.False);
    }

    [Test]
    public void Hotp_Verify_WrongPassword_Rejected()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpHotpService service = OtpServiceFactory.CreateHotpService();

        service.Generate(key, 1, 6);
        Assert.That(service.Verify(key, "000000", syncWindow: 3), Is.False);
    }

    // ---------- TOTP ----------

    [Test]
    public void Totp_Generate_MatchesCoreBitwise()
    {
        IOtpTotp core = OtpTotpFactory.Create();
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();

        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        string expected = core.GenerateTotp(KeyBytes(), 1_700_000_000, 0, 30, 6);
        string actual = service.Generate(key, 1_700_000_000, 0, 30, 6);
        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void Totp_Verify_WithinPastAndFutureWindow_Accepts()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();

        const ulong t0 = 0;
        const uint ts = 30;
        const ulong tUnix = 1_700_000_000;

        // Пароль шага T−1 (часы клиента отстают на один шаг).
        string pastPassword = service.Generate(key, tUnix - ts, t0, ts, 6);
        Assert.That(service.Verify(key, pastPassword, tUnix, t0, ts, pastSteps: 1, futureSteps: 1), Is.True);

        // Пароль шага T+1 (часы клиента спешат).
        string futurePassword = service.Generate(key, tUnix + ts, t0, ts, 6);
        Assert.That(service.Verify(key, futurePassword, tUnix, t0, ts, pastSteps: 1, futureSteps: 1), Is.True);
    }

    [Test]
    public void Totp_Verify_OutsideWindow_Rejected()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();

        const ulong t0 = 0;
        const uint ts = 30;
        const ulong tUnix = 1_700_000_000;

        string farPassword = service.Generate(key, tUnix + 5 * ts, t0, ts, 6);
        Assert.That(service.Verify(key, farPassword, tUnix, t0, ts, pastSteps: 1, futureSteps: 1), Is.False);
    }

    [Test]
    public void Totp_Verify_ReplayWithinWindow_Rejected()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();

        const ulong t0 = 0;
        const uint ts = 30;
        const ulong tUnix = 1_700_000_000;

        string password = service.Generate(key, tUnix, t0, ts, 6);
        Assert.That(service.Verify(key, password, tUnix, t0, ts, pastSteps: 1, futureSteps: 1), Is.True);

        // Повторное предъявление в рамках того же принятого окна отклоняется.
        Assert.That(service.Verify(key, password, tUnix, t0, ts, pastSteps: 1, futureSteps: 1), Is.False);
    }

    [Test]
    public void Totp_Verify_T0ExceedsT_ThrowsArgumentException()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpTotpService service = OtpServiceFactory.CreateTotpService();

        var ex = Assert.Throws<ArgumentException>(() =>
            service.Verify(key, "123456", tUnix: 100, t0: 200, timeStepSeconds: 30, pastSteps: 0, futureSteps: 0));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-103"));
    }

    // ---------- OCRA ----------

    [Test]
    public void Ocra_Generate_MatchesCoreBitwise()
    {
        IOtpOcra core = OtpOcraFactory.Create();
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();

        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-8:C-QN08-PHBELT-S064-T1M");
        byte[] passwordHash = Convert.FromHexString(
            "ABEF9725D4C5A83597A367D14494CC2542F20F659DDFECC961A3EC550CBA8C75");
        byte[] sessionId = Convert.FromHexString(
            "B194BAC80A08F53B366D008E584A5DE48504FA9D1BB6C7AC252E72C202FDCE0D" +
            "5BE3D61217B96181FE6786AD716B890B5CB0C0FF33C356B835C405AED8E07F99");

        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        string expected = core.Generate(KeyBytes(), descriptor, "21157984"u8, 0xBE32971343FC9A4BUL,
            passwordHash, sessionId, 24152759);
        string actual = service.Generate(key, descriptor, "21157984"u8, 0xBE32971343FC9A4BUL,
            passwordHash, sessionId, 24152759);
        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void Ocra_Verify_ServerAndClientPasswordsMatch_Accepts()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();

        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        string clientPassword = service.Generate(key, descriptor, "12345678"u8);

        Assert.That(service.Verify(key, descriptor, clientPassword, "12345678"u8), Is.True);
    }

    [Test]
    public void Ocra_Verify_WrongPassword_Rejected()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();

        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08");
        service.Generate(key, descriptor, "12345678"u8);

        Assert.That(service.Verify(key, descriptor, "000000", "12345678"u8), Is.False);
    }

    [Test]
    public void Ocra_Verify_ServerDrivenCounter_AcceptsAndShifts()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();

        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:C-QN08");
        string password = service.Generate(key, descriptor, "11112222"u8, counter: 1);

        Assert.That(service.Verify(key, descriptor, password, "11112222"u8), Is.True);
        // Replay того же пароля отклоняется.
        Assert.That(service.Verify(key, descriptor, password, "11112222"u8), Is.False);

        // Счётчик сервиса сдвинулся: пароль для C=2 принимается.
        string next = service.Generate(key, descriptor, "33334444"u8, counter: 2);
        Assert.That(service.Verify(key, descriptor, next, "33334444"u8), Is.True);
    }

    [Test]
    public void Ocra_Verify_FlagMismatch_ThrowsBrngNet104()
    {
        using var key = SecureCryptoKeyFactory.Create(KeyBytes());
        using IOtpOcraService service = OtpServiceFactory.CreateOcraService();

        var descriptor = OcraDescriptor.Create("OCRA-1:HOTP-HBELT-6:QN08"); // без флага C
        var ex = Assert.Throws<ArgumentException>(() =>
            service.Verify(key, descriptor, "123456", "12345678"u8, counter: 1));
        Assert.That(ex!.Message, Does.Contain("BRNG-NET-104"));
    }
}
