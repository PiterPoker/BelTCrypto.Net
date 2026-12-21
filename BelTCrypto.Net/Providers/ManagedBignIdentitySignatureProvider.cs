using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Providers;

/// <summary>Адаптер сервиса bign-ibs к защищённому личному ключу.</summary>
internal sealed class ManagedBignIdentitySignatureProvider : IManagedBignIdentitySignatureProvider
{
    private readonly IBignIdentitySignatureService _identitySignatureService;

    internal ManagedBignIdentitySignatureProvider(IBignIdentitySignatureService identitySignatureService)
    {
        ArgumentNullException.ThrowIfNull(identitySignatureService);
        _identitySignatureService = identitySignatureService;
    }

    /// <inheritdoc />
    public void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> id,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<byte> privateKey = stackalloc byte[key.KeyLength];
        try
        {
            key.UnmaskInto(privateKey);
            _identitySignatureService.SignDeterministic(
                key.Parameters, id, message, privateKey, additionalData, signature);
        }
        catch
        {
            signature.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    /// <inheritdoc />
    public void SignHashDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash,
        ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<byte> privateKey = stackalloc byte[key.KeyLength];
        try
        {
            key.UnmaskInto(privateKey);
            _identitySignatureService.SignHash(
                key.Parameters, hashOidDer, idHash, messageHash, privateKey, additionalData, signature);
        }
        catch
        {
            signature.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }
}
