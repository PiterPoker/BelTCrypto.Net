using BelTCrypto.Core;

namespace BelTCrypto.Net.Interfaces;

/// <summary>
/// Защищённое представление личного ключа bign.
/// </summary>
public interface ISecureBignPrivateKey : IDisposable
{
    /// <summary>Технический идентификатор экземпляра ключа.</summary>
    Guid Id { get; }

    /// <summary>Открытые параметры эллиптической кривой.</summary>
    BignCurveParameters Parameters { get; }

    /// <summary>Длина личного ключа в байтах.</summary>
    int KeyLength { get; }

    /// <summary>
    /// Передаёт временную копию личного ключа только внутри указанной операции.
    /// </summary>
    /// <param name="operation">Операция, использующая личный ключ.</param>
    void UseKey(Action<ReadOnlySpan<byte>> operation);

    /// <summary>
    /// Размаскирует личный ключ в буфер вызывающего кода.
    /// Вызывающий код обязан очистить буфер после использования.
    /// </summary>
    /// <param name="destination">Буфер длиной <see cref="KeyLength"/> байт.</param>
    void UnmaskInto(Span<byte> destination);
}
