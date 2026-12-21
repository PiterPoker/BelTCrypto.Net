using System.Security.Cryptography;
using BelTCrypto.Core.Interfaces;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Providers;

/// <summary>Адаптер сервиса ЭЦП bign к защищённому личному ключу.</summary>
internal sealed class ManagedBignSignatureProvider : IManagedBignSignatureProvider
{
    private readonly IBignSignatureService _signatureService;

    internal ManagedBignSignatureProvider(IBignSignatureService signatureService)
    {
        ArgumentNullException.ThrowIfNull(signatureService);
        _signatureService = signatureService;
    }

    /// <inheritdoc />
    public void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<byte> privateKey = stackalloc byte[key.KeyLength];
        try
        {
            key.UnmaskInto(privateKey);
            _signatureService.SignDeterministic(
                key.Parameters, message, privateKey, additionalData, signature);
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
        ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> additionalData, Span<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<byte> privateKey = stackalloc byte[key.KeyLength];
        try
        {
            key.UnmaskInto(privateKey);
            _signatureService.SignHash(
                key.Parameters, hashOidDer, hashValue, privateKey, additionalData, signature);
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
