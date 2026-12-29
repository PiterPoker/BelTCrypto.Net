namespace BelTCrypto.Net.Interfaces;

public interface ISecureCryptoKey : IDisposable
{
    Guid Id { get; }

    /// <summary>Длина ключевого материала в байтах.</summary>
    int Length { get; }

    void UseKey(Action<ReadOnlySpan<byte>> cryptoOperation);
    void UnmaskInto(Span<byte> destination);
}