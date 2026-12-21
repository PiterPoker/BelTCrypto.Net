using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core;

/// <summary>DER-кодек Signature, SignatureValue и IdSignatureValue.</summary>
internal sealed class BignSignatureValueCodec : IBignSignatureValueCodec
{
    public byte[] EncodeSignature(ReadOnlySpan<byte> signature)
    {
        ValidateSignature(signature);
        return BignDerWriter.BitString(signature);
    }

    public byte[] DecodeSignature(ReadOnlySpan<byte> der)
    {
        var reader = new BignDerReader(der);
        byte[] signature = reader.ReadBitString().ToArray();
        reader.EnsureEnd();
        ValidateSignature(signature);
        return signature;
    }

    public byte[] EncodeSignatureValue(ReadOnlySpan<byte> signature)
    {
        ValidateSignature(signature);
        return BignDerWriter.OctetString(signature);
    }

    public byte[] DecodeSignatureValue(ReadOnlySpan<byte> der)
    {
        var reader = new BignDerReader(der);
        byte[] signature = reader.ReadOctetString().ToArray();
        reader.EnsureEnd();
        ValidateSignature(signature);
        return signature;
    }

    public byte[] EncodeIdSignatureValue(ReadOnlySpan<byte> signature)
    {
        ValidateIdSignature(signature);
        return BignDerWriter.OctetString(signature);
    }

    public byte[] DecodeIdSignatureValue(ReadOnlySpan<byte> der)
    {
        var reader = new BignDerReader(der);
        byte[] signature = reader.ReadOctetString().ToArray();
        reader.EnsureEnd();
        ValidateIdSignature(signature);
        return signature;
    }

    private static void ValidateSignature(ReadOnlySpan<byte> signature)
    {
        if (signature.Length is not (48 or 72 or 96))
            throw new ArgumentException("ASN-013: Обычная подпись должна содержать 48, 72 или 96 байт.", nameof(signature));
    }

    private static void ValidateIdSignature(ReadOnlySpan<byte> signature)
    {
        if (signature.Length is not (112 or 168 or 224))
            throw new ArgumentException("ASN-013: ИЭЦП с открытым ключом должна содержать 112, 168 или 224 байта.", nameof(signature));
    }
}
