
namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Сервис одноразовых паролей HOTP (СТБ 34.101.47-2017, Приложение А, otp-hotp).
/// Генерация — stateless; верификация — stateful: сервис хранит серверный счётчик
/// и защищает от повторного предъявления пароля (значения ≤ текущего счётчика отклоняются).
/// </summary>
public interface IOtpHotpService : IDisposable
{
    /// <summary>Генерирует одноразовый пароль для значения счётчика (клиентская сторона).</summary>
    string Generate(ISecureCryptoKey key, ulong counter, int digits);

    /// <summary>
    /// Серверная верификация: пароль проверяется для значений счётчика
    /// C_server+1 … C_server+syncWindow (по модулю 2⁶⁴). При совпадении счётчик
    /// сервера перемещается на принятое значение; иначе не меняется, возвращается false.
    /// </summary>
    bool Verify(ISecureCryptoKey key, string password, int syncWindow);
}
