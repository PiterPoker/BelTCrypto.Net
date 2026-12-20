namespace BelTCrypto.Core;

/// <summary>
/// Неизменяемый набор параметров эллиптической кривой bign
/// (СТБ 34.101.45-2013, п. 6.1.1, Приложение Б). Конструктор проверяет только
/// структурную согласованность длин буферов; математическая проверка параметров
/// выполняется отдельно через bign-valec (п. 6.1.4).
/// </summary>
public sealed class BignCurveParameters
{
    private readonly byte[] _p;
    private readonly byte[] _a;
    private readonly byte[] _b;
    private readonly byte[] _seed;
    private readonly byte[] _gx;
    private readonly byte[] _gy;
    private readonly byte[] _q;
    private readonly byte[] _oid;

    /// <summary>
    /// Создаёт набор параметров кривой с защитным копированием всех буферов.
    /// </summary>
    /// <param name="level">Уровень стойкости l ∈ {128, 192, 256} (бит).</param>
    /// <param name="p">Модуль поля F_p (little-endian, n = l / 4 байт).</param>
    /// <param name="a">Коэффициент a кривой (little-endian, n байт).</param>
    /// <param name="b">Коэффициент b кривой (little-endian, n байт).</param>
    /// <param name="seed">Начальное значение seed (little-endian, 8 байт).</param>
    /// <param name="gx">Координата x_G базовой точки G (little-endian, n байт).</param>
    /// <param name="gy">Координата y_G базовой точки G (little-endian, n байт).</param>
    /// <param name="q">Порядок группы q (little-endian, n байт).</param>
    /// <param name="cofactor">Кофактор h ≥ 1 (для стандартных кривых равен 1).</param>
    /// <param name="oid">DER OID кривой (12 байт либо пустой буфер для пользовательской кривой).</param>
    /// <exception cref="ArgumentException">Нарушена структурная согласованность длин буферов.</exception>
    public BignCurveParameters(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> b,
        ReadOnlySpan<byte> seed,
        ReadOnlySpan<byte> gx,
        ReadOnlySpan<byte> gy,
        ReadOnlySpan<byte> q,
        byte cofactor = 1,
        ReadOnlySpan<byte> oid = default)
    {
        int n = BignValidation.GetOperandBytes(level);
        if (p.Length != n || a.Length != n || b.Length != n ||
            gx.Length != n || gy.Length != n || q.Length != n)
        {
            throw new ArgumentException(BignValidation.FormatOperandLength(n));
        }

        if (seed.Length != 8)
            throw new ArgumentException(BignValidation.Ec004InvalidSeedLength, nameof(seed));

        if (cofactor < 1)
            throw new ArgumentOutOfRangeException(nameof(cofactor), "Кофактор h должен быть не меньше 1.");

        if (oid.Length is not (0 or 12))
            throw new ArgumentException(
                "Идентификатор OID кривой должен быть пустым или иметь длину 12 байт (DER).",
                nameof(oid));

        Level = level;
        OperandBytes = n;
        Cofactor = cofactor;
        _p = p.ToArray();
        _a = a.ToArray();
        _b = b.ToArray();
        _seed = seed.ToArray();
        _gx = gx.ToArray();
        _gy = gy.ToArray();
        _q = q.ToArray();
        _oid = oid.ToArray();
    }

    /// <summary>Уровень стойкости l (128, 192 или 256 бит).</summary>
    public int Level { get; }

    /// <summary>Длина операнда n = l / 4 в байтах (32, 48 или 64).</summary>
    public int OperandBytes { get; }

    /// <summary>Модуль поля F_p в little-endian представлении (n байт).</summary>
    public ReadOnlySpan<byte> P => _p;

    /// <summary>Коэффициент a эллиптической кривой (little-endian, n байт).</summary>
    public ReadOnlySpan<byte> A => _a;

    /// <summary>Коэффициент b эллиптической кривой (little-endian, n байт).</summary>
    public ReadOnlySpan<byte> B => _b;

    /// <summary>Начальное значение seed генерации кривой (little-endian, 8 байт).</summary>
    public ReadOnlySpan<byte> Seed => _seed;

    /// <summary>Координата x_G базовой точки G (little-endian, n байт).</summary>
    public ReadOnlySpan<byte> Gx => _gx;

    /// <summary>Координата y_G базовой точки G (little-endian, n байт).</summary>
    public ReadOnlySpan<byte> Gy => _gy;

    /// <summary>Простой порядок группы q = |E(F_p)| (little-endian, n байт).</summary>
    public ReadOnlySpan<byte> Q => _q;

    /// <summary>Кофактор h (для стандартных кривых равен 1).</summary>
    public byte Cofactor { get; }

    /// <summary>DER OID кривой (12 байт для именованных кривых, пусто для пользовательских).</summary>
    public ReadOnlySpan<byte> Oid => _oid;
}
