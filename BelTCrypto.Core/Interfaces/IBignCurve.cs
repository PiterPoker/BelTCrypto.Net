namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Эллиптическая кривая y² = x³ + ax + b над полем F_p
/// (СТБ 34.101.45-2013, п. 4.2.4). Координаты — little-endian октетные строки
/// длины 2l / 8 байт. Контекст иммутабелен и потокобезопасен.
/// </summary>
public interface IBignCurve
{
    /// <summary>Проверка принадлежности точки (x, y) кривой (п. 6.2.3).</summary>
    bool IsOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y);

    /// <summary>
    /// Сложение точек (п. 4.2.4). Точка на бесконечности кодируется флагом
    /// infinity1/infinity2; результат — в (x3, y3, infinity3).
    /// </summary>
    void Add(
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        ReadOnlySpan<byte> x2, ReadOnlySpan<byte> y2, bool infinity2,
        Span<byte> x3, Span<byte> y3, out bool infinity3);

    /// <summary>Удвоение точки (п. 4.2.4).</summary>
    void Double(
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        Span<byte> x2, Span<byte> y2, out bool infinity2);

    /// <summary>Скалярное умножение: (x2, y2, infinity2) = k * (x1, y1).</summary>
    void MultiplyScalar(
        ReadOnlySpan<byte> k,
        ReadOnlySpan<byte> x1, ReadOnlySpan<byte> y1, bool infinity1,
        Span<byte> x2, Span<byte> y2, out bool infinity2);
}
