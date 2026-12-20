namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Генератор одноразового личного ключа bign-genk (СТБ 34.101.45-2013, п. 6.3.3).
/// Вырабатывает скаляр k ∈ {1, …, q − 1} без отображения в точку эллиптической кривой.
/// </summary>
public interface IBignNonceGenerator
{
    /// <summary>
    /// Вырабатывает одноразовый личный ключ k ∈ {1, …, q − 1} по алгоритму bign-genk
    /// (СТБ 34.101.45-2013, п. 6.3.3).
    /// </summary>
    /// <param name="q">Порядок группы точек (32, 48 или 64 байта little-endian), 2^(2l−1) &lt; q &lt; 2^(2l).</param>
    /// <param name="d">Личный ключ d ∈ {1, …, q − 1} (n байт little-endian).</param>
    /// <param name="hashOidDer">DER-кодированный идентификатор OID(h) функции хэширования h (непустой).</param>
    /// <param name="hashValue">Хэш-значение H = h(X) (n байт little-endian).</param>
    /// <param name="k">Выходной буфер для одноразового ключа k (ровно n байт).</param>
    /// <param name="additionalData">Необязательная строка дополнительных данных t (по умолчанию пустая).</param>
    /// <exception cref="ArgumentException">
    /// Некорректная длина или верхний бит q (GENK-003), пустой OID(h) (GENK-002),
    /// неверная длина H (GENK-001), d вне [1, q−1] (KEY-001) или неверная длина d / k (ARG-001).
    /// </exception>
    void Generate(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default);

    /// <summary>
    /// Вырабатывает одноразовый личный ключ k ∈ {1, …, q − 1} по алгоритму bign-genk
    /// с использованием функции хэширования belt-hash (СТБ 34.101.45-2013, п. 6.3.3).
    /// </summary>
    /// <param name="q">Порядок группы точек (32, 48 или 64 байта little-endian), 2^(2l−1) &lt; q &lt; 2^(2l).</param>
    /// <param name="d">Личный ключ d ∈ {1, …, q − 1} (n байт little-endian).</param>
    /// <param name="hashValue">Хэш-значение H = belt-hash(X) (n байт little-endian).</param>
    /// <param name="k">Выходной буфер для одноразового ключа k (ровно n байт).</param>
    /// <param name="additionalData">Необязательная строка дополнительных данных t (по умолчанию пустая).</param>
    /// <exception cref="ArgumentException">
    /// Некорректная длина или верхний бит q (GENK-003), неверная длина H (GENK-001),
    /// d вне [1, q−1] (KEY-001) или неверная длина d / k (ARG-001).
    /// </exception>
    void GenerateWithBeltHash(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default);
}
