namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// DER-кодек токена bign-keytransport в виде OCTET STRING
/// (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public interface IBignKeyTokenCodec
{
    /// <summary>Кодирует токен ключа как OCTET STRING.</summary>
    byte[] Encode(ReadOnlySpan<byte> token);

    /// <summary>Строго декодирует токен ключа из OCTET STRING.</summary>
    byte[] Decode(ReadOnlySpan<byte> der);
}
