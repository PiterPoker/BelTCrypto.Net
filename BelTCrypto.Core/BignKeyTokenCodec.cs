using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>DER-кодек токена bign-keytransport.</summary>
internal sealed class BignKeyTokenCodec : IBignKeyTokenCodec
{
    public byte[] Encode(ReadOnlySpan<byte> token)
    {
        Validate(token);
        return BignDerWriter.OctetString(token);
    }

    public byte[] Decode(ReadOnlySpan<byte> der)
    {
        var reader = new BignDerReader(der);
        byte[] token = reader.ReadOctetString().ToArray();
        reader.EnsureEnd();
        Validate(token);
        return token;
    }

    private static void Validate(ReadOnlySpan<byte> token)
    {
        if (token.Length < 32 || token.Length % 8 != 0)
            throw new ArgumentException("ASN-014: Токен должен содержать не менее 32 байт и иметь длину, кратную 8.", nameof(token));
    }
}
