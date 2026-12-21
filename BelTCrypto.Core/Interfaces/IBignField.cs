namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Конечное поле F_p, p — простое, p ≡ 3 (mod 4), битовая длина 2l ∈ {256, 384, 512}
/// (СТБ 34.101.45-2013, п. 5.3). Операнды и результаты — little-endian октетные
/// строки длины 2l / 8 байт. Контекст иммутабелен и потокобезопасен.
/// </summary>
public interface IBignField
{
    /// <summary>Битовая длина модуля p (256, 384 или 512).</summary>
    int ModulusLengthBits { get; }

    /// <summary>Сложение в F_p: w = (x + y) mod p.</summary>
    void Add(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w);

    /// <summary>Вычитание в F_p: w = (x - y) mod p.</summary>
    void Sub(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w);

    /// <summary>Умножение в F_p: w = (x * y) mod p.</summary>
    void Mul(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> w);

    /// <summary>Приведение по модулю: w = x mod p. Длина x — до 2 * (2l / 8) байт.</summary>
    void Reduce(ReadOnlySpan<byte> x, Span<byte> w);

    /// <summary>Аддитивная инверсия: w = (-x) mod p.</summary>
    void Negate(ReadOnlySpan<byte> x, Span<byte> w);

    /// <summary>
    /// Мультипликативная инверсия: w = x^(-1) mod p.
    /// Выбрасывает ArgumentException, если x = 0 (деление на ноль в F_p).
    /// </summary>
    void Invert(ReadOnlySpan<byte> x, Span<byte> w);

    /// <summary>
    /// Квадратный корень в F_p (п. 5.3): w = x^((p + 1) / 4) mod p.
    /// Возвращает false, если x — не квадратичный вычет; в этом случае w не определён.
    /// </summary>
    bool Sqrt(ReadOnlySpan<byte> x, Span<byte> w);

    /// <summary>Проверка, является ли x квадратичным вычетом в F_p.</summary>
    bool IsQuadraticResidue(ReadOnlySpan<byte> x);
}
