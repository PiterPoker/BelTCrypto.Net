using BelTCrypto.Core;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Сервис одноразовых паролей OCRA (СТБ 34.101.47-2017, Приложение А, otp-ocra).
/// Генерация — stateless. Верификация stateful: при наличии флага C счётчик сервиса
/// ведётся как в HOTP и сдвигается на принятое значение; повторное предъявление
/// принятого пароля отклоняется. Несоответствие флагов описателя фактическим входам
/// отклоняется ArgumentException (BRNG-NET-104).
/// </summary>
public interface IOtpOcraService : IDisposable
{
    /// <summary>Генерирует одноразовый пароль по описателю D (клиентская сторона).</summary>
    string Generate(ISecureCryptoKey key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);

    /// <summary>
    /// Серверная верификация: генерация на тех же входах и константное сравнение строк.
    /// При флаге C: если <paramref name="counter"/> подан, проверяется ровно оно (и счётчик
    /// сервиса сдвигается на него при совпадении); иначе проверяется C_server+1.
    /// </summary>
    bool Verify(ISecureCryptoKey key, in OcraDescriptor descriptor, string password, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);
}
