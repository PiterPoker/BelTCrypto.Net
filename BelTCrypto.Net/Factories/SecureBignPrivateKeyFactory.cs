using BelTCrypto.Core;
using BelTCrypto.Net.Interfaces;

namespace BelTCrypto.Net.Factories;

/// <summary>Фабрика защищённых личных ключей bign.</summary>
public static class SecureBignPrivateKeyFactory
{
    /// <summary>Создаёт защищённый личный ключ и проверяет его длину и диапазон.</summary>
    public static ISecureBignPrivateKey Create(BignCurveParameters parameters,
        ReadOnlySpan<byte> privateKey, Guid? id = null)
        => new SecureBignPrivateKey(parameters, privateKey, id);
}
