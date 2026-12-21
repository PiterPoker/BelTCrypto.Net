namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Обработчик вычисления канонического порядка группы точек q = |E_{a,b}(F_p)|
/// эллиптической кривой (СТБ 34.101.45-2013, п. 6.1.2, шаг 6 п. 6.1.3).
/// </summary>
/// <param name="p">Модуль конечного поля F_p (little-endian, n байт).</param>
/// <param name="a">Коэффициент a кривой (little-endian, n байт).</param>
/// <param name="b">Коэффициент b кривой (little-endian, n байт).</param>
/// <param name="q">Выходной буфер для записи порядка группы q (little-endian, n байт).</param>
/// <param name="cancellationToken">Токен кооперативной отмены длительного подсчёта порядка.</param>
/// <returns>
/// <see langword="true"/>, если канонический порядок q записан в <paramref name="q"/>;
/// <see langword="false"/>, если кривая отбраковывается и перебор продолжается со следующим seed.
/// </returns>
public delegate bool BignPointCountHandler(
    ReadOnlySpan<byte> p,
    ReadOnlySpan<byte> a,
    ReadOnlySpan<byte> b,
    Span<byte> q,
    CancellationToken cancellationToken);
