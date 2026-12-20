namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Сервис генерации ключевых пар и проверки открытых ключей bign
/// (СТБ 34.101.45-2013, п. 6.2.2 bign-genkeypair, п. 6.2.3 bign-valpubkey).
/// Реализация не хранит изменяемого состояния между вызовами и потокобезопасна.
/// </summary>
public interface IBignKeyService
{
    /// <summary>
    /// Генерирует ключевую пару (d, Q = d·G) методом отбраковки случайных кандидатов
    /// (п. 6.2.2, шаги 1–3) и записывает результаты в буферы вызывающего кода.
    /// Буфер личного ключа <paramref name="d"/> рекомендуется выделять через stackalloc
    /// и затирать через CryptographicOperations.ZeroMemory после использования.
    /// </summary>
    /// <param name="parameters">Валидные параметры эллиптической кривой.</param>
    /// <param name="d">Выходной буфер личного ключа d ∈ {1, …, q − 1} (little-endian, ровно n байт).</param>
    /// <param name="publicKey">Выходной буфер открытого ключа x_Q ‖ y_Q (little-endian, ровно 2n байт).</param>
    /// <exception cref="ArgumentNullException">Параметры кривой не заданы.</exception>
    /// <exception cref="ArgumentException">
    /// Неверная длина буфера d (ARG-001), длина publicKey ≠ 2n (KEY-002)
    /// или порядок q вне диапазона 2^(2l-1) &lt; q &lt; 2^(2l) (KEY-003).
    /// </exception>
    void GenerateKeyPair(BignCurveParameters parameters, Span<byte> d, Span<byte> publicKey);

    /// <summary>
    /// Генерирует ключевую пару (d, Q = d·G) для встроенной именованной кривой (Приложение Б).
    /// </summary>
    /// <param name="curve">Идентификатор встроенной кривой.</param>
    /// <param name="d">Выходной буфер личного ключа d (little-endian, ровно n байт).</param>
    /// <param name="publicKey">Выходной буфер открытого ключа x_Q ‖ y_Q (little-endian, ровно 2n байт).</param>
    /// <exception cref="ArgumentException">Неизвестная кривая (CURVE-001) или нарушены длины буферов (ARG-001, KEY-002).</exception>
    void GenerateKeyPair(BignNamedCurve curve, Span<byte> d, Span<byte> publicKey);

    /// <summary>
    /// Генерирует ключевую пару (d, Q = d·G) в виде объекта <see cref="BignKeyPair"/>,
    /// освобождение которого затирает личный ключ в памяти.
    /// </summary>
    /// <param name="parameters">Валидные параметры эллиптической кривой.</param>
    /// <returns>Новая пара ключей; вызывающий код обязан вызвать <see cref="BignKeyPair.Dispose"/>.</returns>
    /// <exception cref="ArgumentNullException">Параметры кривой не заданы.</exception>
    /// <exception cref="ArgumentException">Некорректный порядок q в параметрах (KEY-003).</exception>
    BignKeyPair GenerateKeyPair(BignCurveParameters parameters);

    /// <summary>
    /// Генерирует ключевую пару (d, Q = d·G) для встроенной именованной кривой в виде <see cref="BignKeyPair"/>.
    /// </summary>
    /// <param name="curve">Идентификатор встроенной кривой.</param>
    /// <returns>Новая пара ключей; вызывающий код обязан вызвать <see cref="BignKeyPair.Dispose"/>.</returns>
    /// <exception cref="ArgumentException">Неизвестная кривая (CURVE-001).</exception>
    BignKeyPair GenerateKeyPair(BignNamedCurve curve);

    /// <summary>
    /// Детерминированно вычисляет открытый ключ Q = d·G по заданному личному ключу
    /// (п. 6.2.2, шаги 2–3). Проверяет длину d = n байт и диапазон 1 ≤ d ≤ q − 1.
    /// </summary>
    /// <param name="parameters">Валидные параметры эллиптической кривой.</param>
    /// <param name="d">Личный ключ d ∈ {1, …, q − 1} (little-endian, ровно n байт).</param>
    /// <param name="publicKey">Выходной буфер открытого ключа x_Q ‖ y_Q (little-endian, ровно 2n байт).</param>
    /// <exception cref="ArgumentNullException">Параметры кривой не заданы.</exception>
    /// <exception cref="ArgumentException">
    /// Неверная длина d (ARG-001), длина publicKey ≠ 2n (KEY-002),
    /// d вне диапазона [1, q − 1] (KEY-001) или некорректный порядок q (KEY-003).
    /// </exception>
    void ComputePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> d, Span<byte> publicKey);

    /// <summary>
    /// Детерминированно вычисляет открытый ключ Q = d·G для встроенной именованной кривой.
    /// </summary>
    /// <param name="curve">Идентификатор встроенной кривой.</param>
    /// <param name="d">Личный ключ d ∈ {1, …, q − 1} (little-endian, ровно n байт).</param>
    /// <param name="publicKey">Выходной буфер открытого ключа x_Q ‖ y_Q (little-endian, ровно 2n байт).</param>
    /// <exception cref="ArgumentException">Неизвестная кривая (CURVE-001) или ошибка валидации входов.</exception>
    void ComputePublicKey(BignNamedCurve curve, ReadOnlySpan<byte> d, Span<byte> publicKey);

    /// <summary>
    /// Проверяет корректность открытого ключа bign-valpubkey (п. 6.2.3): координаты
    /// 0 ≤ x_Q, y_Q &lt; p (нулевая x_Q допустима) и уравнение кривой
    /// y_Q² ≡ x_Q³ + a·x_Q + b (mod p). Проверка q·Q = O не выполняется.
    /// </summary>
    /// <param name="parameters">Валидные параметры эллиптической кривой.</param>
    /// <param name="publicKey">Открытый ключ x_Q ‖ y_Q (little-endian, ровно 2n байт).</param>
    /// <returns><see langword="true"/> («ДА»), если ключ корректен; иначе <see langword="false"/> («НЕТ»).</returns>
    /// <exception cref="ArgumentNullException">Параметры кривой не заданы.</exception>
    /// <exception cref="ArgumentException">Длина буфера открытого ключа не равна 2n байтам (KEY-002).</exception>
    bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> publicKey);

    /// <summary>
    /// Проверяет корректность открытого ключа bign-valpubkey (п. 6.2.3) по раздельным координатам:
    /// 0 ≤ x_Q, y_Q &lt; p и y_Q² ≡ x_Q³ + a·x_Q + b (mod p). Проверка q·Q = O не выполняется.
    /// </summary>
    /// <param name="parameters">Валидные параметры эллиптической кривой.</param>
    /// <param name="xQ">Координата x_Q (little-endian, ровно n байт).</param>
    /// <param name="yQ">Координата y_Q (little-endian, ровно n байт).</param>
    /// <returns><see langword="true"/> («ДА»), если точка принадлежит кривой и лежит в поле; иначе <see langword="false"/> («НЕТ»).</returns>
    /// <exception cref="ArgumentNullException">Параметры кривой не заданы.</exception>
    /// <exception cref="ArgumentException">Длина координаты xQ или yQ не равна n байтам (ARG-001).</exception>
    bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> xQ, ReadOnlySpan<byte> yQ);
}
