using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Providers;

/// <summary>Адаптер транспорта ключа bign к защищённому личному ключу.</summary>
internal sealed class ManagedBignKeyTransportProvider : IManagedBignKeyTransportProvider
{
    private readonly IBignKeyTransport _keyTransport;

    internal ManagedBignKeyTransportProvider(IBignKeyTransport keyTransport)
    {
        ArgumentNullException.ThrowIfNull(keyTransport);
        _keyTransport = keyTransport;
    }

    /// <inheritdoc />
    public bool TryUnwrap(ISecureBignPrivateKey key, ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> header, Span<byte> unwrappedKey)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<byte> privateKey = stackalloc byte[key.KeyLength];
        try
        {
            key.UnmaskInto(privateKey);
            return _keyTransport.TryUnwrap(
                key.Parameters, token, header, privateKey, unwrappedKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }
}
