namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Сервис генерации и проверки параметров эллиптических кривых bign
/// (СТБ 34.101.45-2013, п. 6.1.3 bign-genec, п. 6.1.4 bign-valec).
/// Реализация не хранит состояние между вызовами и потокобезопасна.
/// </summary>
public interface IBignEcParametersService
{
    /// <summary>
    /// Генерирует параметры эллиптической кривой bign-genec (п. 6.1.3, шаги 1–9)
    /// с вычислением порядка группы через внешний обработчик <paramref name="pointCounter"/>.
    /// </summary>
    /// <param name="level">Уровень стойкости l ∈ {128, 192, 256} (бит).</param>
    /// <param name="p">Простой модуль поля F_p длины n = l / 4 байт, p ≡ 3 (mod 4), 2^(2l-1) &lt; p &lt; 2^(2l).</param>
    /// <param name="a">Коэффициент кривой a (little-endian, n байт), 0 &lt; a &lt; p.</param>
    /// <param name="seed">Начальное значение seed (little-endian, 8 байт).</param>
    /// <param name="pointCounter">Обработчик подсчёта порядка группы q (п. 6.1.2).</param>
    /// <param name="onSeedRejected">Необязательное уведомление об отбраковке seed.</param>
    /// <param name="cancellationToken">Токен отмены перебора seed.</param>
    /// <returns>Неизменяемые параметры кривой с кофактором h = 1 и пустым Oid.</returns>
    BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        BignPointCountHandler pointCounter,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Генерирует параметры эллиптической кривой bign-genec (п. 6.1.3, шаги 1–5, 7–9)
    /// с уже известным порядком группы <paramref name="knownOrder"/>. Порядок проходит
    /// все проверки шага 7; при его отбраковке seed увеличивается до отмены операции.
    /// </summary>
    /// <param name="level">Уровень стойкости l ∈ {128, 192, 256} (бит).</param>
    /// <param name="p">Простой модуль поля F_p длины n = l / 4 байт, p ≡ 3 (mod 4), 2^(2l-1) &lt; p &lt; 2^(2l).</param>
    /// <param name="a">Коэффициент кривой a (little-endian, n байт), 0 &lt; a &lt; p.</param>
    /// <param name="seed">Начальное значение seed (little-endian, 8 байт).</param>
    /// <param name="knownOrder">Известный порядок группы q (little-endian, ровно n байт).</param>
    /// <param name="onSeedRejected">Необязательное уведомление об отбраковке seed.</param>
    /// <param name="cancellationToken">Токен отмены перебора seed.</param>
    /// <returns>Неизменяемые параметры кривой с кофактором h = 1 и пустым Oid.</returns>
    BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        ReadOnlySpan<byte> knownOrder,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Проверяет корректность параметров эллиптической кривой bign-valec (п. 6.1.4, шаги 1–6),
    /// включая воспроизведение b из seed, каноничность базовой точки G = (0, b^((p+1)/4) mod p)
    /// и условие q·G = O.
    /// </summary>
    /// <param name="parameters">Проверяемый набор параметров кривой.</param>
    /// <returns><see langword="true"/> («ДА»), если параметры корректны; иначе <see langword="false"/> («НЕТ»).</returns>
    /// <exception cref="ArgumentNullException">Параметры не заданы.</exception>
    /// <exception cref="ArgumentException">Нарушены длины буферов параметров (ARG-001, EC-004).</exception>
    bool Validate(BignCurveParameters parameters);
}
