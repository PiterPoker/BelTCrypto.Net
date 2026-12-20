using System.Security.Cryptography;

namespace BelTCrypto.Core;

/// <summary>
/// Пара ключей эллиптической кривой bign (СТБ 34.101.45-2013, п. 6.2.2).
/// Личный ключ d хранится в закреплённом (pinned) массиве и затирается
/// при вызове <see cref="Dispose"/>.
/// </summary>
public sealed class BignKeyPair : IDisposable
{
    private readonly byte[] _privateKey;
    private readonly byte[] _publicKey;
    private bool _isDisposed;

    /// <summary>
    /// Создаёт пару ключей с защитным копированием личного ключа в pinned-массив
    /// и открытого ключа x_Q ‖ y_Q в управляемый массив.
    /// </summary>
    /// <param name="privateKey">Личный ключ d (little-endian, n байт).</param>
    /// <param name="publicKey">Открытый ключ x_Q ‖ y_Q (little-endian, 2n байт).</param>
    /// <exception cref="ArgumentException">Некорректная длина личного или открытого ключа.</exception>
    public BignKeyPair(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
    {
        int n = privateKey.Length switch
        {
            32 or 48 or 64 => privateKey.Length,
            _ => throw new ArgumentException(
                "Длина личного ключа d должна быть 32, 48 или 64 байта (2l бит).",
                nameof(privateKey))
        };

        if (publicKey.Length != 2 * n)
            throw new ArgumentException(BignValidation.Key002InvalidPublicKeyLength, nameof(publicKey));

        _privateKey = GC.AllocateArray<byte>(n, pinned: true);
        privateKey.CopyTo(_privateKey);
        _publicKey = publicKey.ToArray();
    }

    /// <summary>Личный ключ d (little-endian, n байт).</summary>
    /// <exception cref="ObjectDisposedException">Объект уже освобождён.</exception>
    public ReadOnlySpan<byte> PrivateKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            return _privateKey;
        }
    }

    /// <summary>Открытый ключ x_Q ‖ y_Q (little-endian, 2n байт).</summary>
    /// <exception cref="ObjectDisposedException">Объект уже освобождён.</exception>
    public ReadOnlySpan<byte> PublicKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            return _publicKey;
        }
    }

    /// <summary>Координата x_Q открытого ключа (little-endian, n байт).</summary>
    /// <exception cref="ObjectDisposedException">Объект уже освобождён.</exception>
    public ReadOnlySpan<byte> Qx
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            return _publicKey.AsSpan(0, _publicKey.Length / 2);
        }
    }

    /// <summary>Координата y_Q открытого ключа (little-endian, n байт).</summary>
    /// <exception cref="ObjectDisposedException">Объект уже освобождён.</exception>
    public ReadOnlySpan<byte> Qy
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            return _publicKey.AsSpan(_publicKey.Length / 2);
        }
    }

    /// <summary>
    /// Затирает личный ключ через <see cref="CryptographicOperations.ZeroMemory"/>.
    /// Повторный вызов безопасен.
    /// </summary>
    public void Dispose()
    {
        if (_isDisposed)
            return;

        CryptographicOperations.ZeroMemory(_privateKey);
        _isDisposed = true;
        GC.SuppressFinalize(this);
    }
}
