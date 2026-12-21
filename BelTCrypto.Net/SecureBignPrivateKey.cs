using System.Security.Cryptography;
using BelTCrypto.Core;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net;

/// <summary>
/// Личный ключ bign, хранящийся в закреплённых массивах под случайной XOR-маской.
/// </summary>
internal sealed class SecureBignPrivateKey : ISecureBignPrivateKey
{
    private readonly byte[] _maskedKey;
    private readonly byte[] _mask;
    private bool _isDisposed;

    internal SecureBignPrivateKey(BignCurveParameters parameters,
        ReadOnlySpan<byte> privateKey, Guid? id = null)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Parameters = parameters;
        KeyLength = parameters.OperandBytes;
        if (id == Guid.Empty)
            throw new ArgumentException("BKEY-006: Идентификатор ключа не может быть Guid.Empty.", nameof(id));
        if (privateKey.Length != KeyLength)
        {
            throw new ArgumentException(
                $"BKEY-002: Личный ключ bign должен быть {KeyLength} байт.", nameof(privateKey));
        }
        if (IsZero(privateKey) || CompareLittleEndian(privateKey, parameters.Q) >= 0)
        {
            throw new ArgumentException(
                "BKEY-003: Личный ключ d должен быть числом из диапазона [1, q-1].", nameof(privateKey));
        }

        Id = id ?? Guid.NewGuid();
        _maskedKey = GC.AllocateArray<byte>(KeyLength, pinned: true);
        _mask = GC.AllocateArray<byte>(KeyLength, pinned: true);
        RandomNumberGenerator.Fill(_mask);
        for (int i = 0; i < KeyLength; i++)
            _maskedKey[i] = (byte)(privateKey[i] ^ _mask[i]);
    }

    /// <inheritdoc />
    public Guid Id { get; }

    /// <inheritdoc />
    public BignCurveParameters Parameters { get; }

    /// <inheritdoc />
    public int KeyLength { get; }

    /// <inheritdoc />
    public void UseKey(Action<ReadOnlySpan<byte>> operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ObjectDisposedException.ThrowIf(_isDisposed, this);

        Span<byte> rawKey = stackalloc byte[KeyLength];
        try
        {
            Unmask(rawKey);
            operation(rawKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    /// <inheritdoc />
    public void UnmaskInto(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        if (destination.Length != KeyLength)
            throw new ArgumentException($"BKEY-005: Размер буфера должен быть {KeyLength} байт.", nameof(destination));

        Unmask(destination);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_isDisposed)
            return;

        CryptographicOperations.ZeroMemory(_maskedKey);
        CryptographicOperations.ZeroMemory(_mask);
        _isDisposed = true;
    }

    private void Unmask(Span<byte> destination)
    {
        for (int i = 0; i < KeyLength; i++)
            destination[i] = (byte)(_maskedKey[i] ^ _mask[i]);
    }

    private static bool IsZero(ReadOnlySpan<byte> value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] != 0)
                return false;
        }
        return true;
    }

    private static int CompareLittleEndian(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        for (int i = left.Length - 1; i >= 0; i--)
        {
            int comparison = left[i].CompareTo(right[i]);
            if (comparison != 0)
                return comparison;
        }
        return 0;
    }
}
