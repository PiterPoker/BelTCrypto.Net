namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// DER-кодек значений ЭЦП и ИЭЦП (СТБ 34.101.45-2013, Приложение Д).
/// </summary>
public interface IBignSignatureValueCodec
{
    /// <summary>Кодирует обычную подпись S0 ‖ S1 как BIT STRING.</summary>
    byte[] EncodeSignature(ReadOnlySpan<byte> signature);

    /// <summary>Декодирует обычную подпись из BIT STRING.</summary>
    byte[] DecodeSignature(ReadOnlySpan<byte> der);

    /// <summary>Кодирует обычную подпись S0 ‖ S1 как OCTET STRING.</summary>
    byte[] EncodeSignatureValue(ReadOnlySpan<byte> signature);

    /// <summary>Декодирует обычную подпись из OCTET STRING.</summary>
    byte[] DecodeSignatureValue(ReadOnlySpan<byte> der);

    /// <summary>Кодирует ИЭЦП с открытым ключом S ‖ R как OCTET STRING.</summary>
    byte[] EncodeIdSignatureValue(ReadOnlySpan<byte> signature);

    /// <summary>Декодирует ИЭЦП с открытым ключом из OCTET STRING.</summary>
    byte[] DecodeIdSignatureValue(ReadOnlySpan<byte> der);
}
