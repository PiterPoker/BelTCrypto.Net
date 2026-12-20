namespace BelTCrypto.Core;

/// <summary>
/// Общие константы сообщений об ошибках и побайтовые операции над
/// little-endian октетными строками для механизмов bign (СТБ 34.101.45-2013).
/// </summary>
internal static class BignValidation
{
    /// <summary>EC-001: недопустимый уровень стойкости l.</summary>
    internal const string Ec001InvalidLevel = "Уровень стойкости l должен быть равен 128, 192 или 256.";

    /// <summary>EC-002: недопустимый модуль p.</summary>
    internal const string Ec002InvalidModulus =
        "Модуль p должен быть простым числом длиной 2l бит, большим 2^(2l-1) и сравнимым с 3 по модулю 4.";

    /// <summary>EC-003: недопустимый коэффициент a.</summary>
    internal const string Ec003InvalidCoefficientA = "Коэффициент a должен удовлетворять условию 0 < a < p.";

    /// <summary>EC-004: длина параметра seed не равна 8 байтам.</summary>
    internal const string Ec004InvalidSeedLength = "Параметр seed должен быть 8 байт (64 бит).";

    /// <summary>EC-005: не задан обработчик подсчёта порядка группы.</summary>
    internal const string Ec005NullPointCounter =
        "Обработчик вычисления порядка группы (pointCounter) не может быть null.";

    /// <summary>EC-006 / ARG-001: шаблон сообщения о длине операнда.</summary>
    internal const string Arg001OperandLength = "Операнд должен быть {n} байт (2l бит).";

    /// <summary>CURVE-001: неизвестное значение именованной кривой.</summary>
    internal const string Curve001UnknownNamedCurve = "Неизвестная именованная кривая bign.";

    /// <summary>CURVE-002: кривая по имени или OID не найдена.</summary>
    internal const string Curve002UnknownCurve = "Неизвестное имя или идентификатор OID кривой bign.";

    /// <summary>KEY-001: личный ключ вне диапазона [1, q - 1].</summary>
    internal const string Key001InvalidPrivateKey = "Личный ключ d должен быть числом из диапазона [1, q-1].";

    /// <summary>KEY-002: длина единого буфера открытого ключа не равна 2n байтам.</summary>
    internal const string Key002InvalidPublicKeyLength =
        "Открытый ключ должен состоять из 2n байт (координаты x и y по n байт).";

    /// <summary>KEY-003: некорректный порядок q в параметрах кривой.</summary>
    internal const string Key003InvalidOrder =
        "Порядок q должен удовлетворять условию 2^(2l-1) < q < 2^(2l) (n = 32, 48 или 64 байта).";

    /// <summary>KEY-004: не задан обработчик источника случайности.</summary>
    internal const string Key004NullRandomFill =
        "Обработчик источника случайности (randomFill) не может быть null.";

    /// <summary>GENK-001: длина хэш-значения H не равна n байтам.</summary>
    internal const string Genk001InvalidHashLength = "Хэш-значение H должно быть 2l бит (n байт).";

    /// <summary>GENK-002: пустой DER OID хэш-функции.</summary>
    internal const string Genk002EmptyHashOid = "Идентификатор OID(h) не может быть пустым.";

    /// <summary>GENK-003: некорректный порядок q для bign-genk (тот же текст, что KEY-003).</summary>
    internal const string Genk003InvalidOrder = Key003InvalidOrder;

    /// <summary>Сообщение ARG-001 / EC-006 с подставленной длиной операнда n.</summary>
    internal static string FormatOperandLength(int operandBytes)
        => $"Операнд должен быть {operandBytes} байт (2l бит).";

    /// <summary>Возвращает длину операнда n = l / 4 в байтах для l ∈ {128, 192, 256}.</summary>
    internal static int GetOperandBytes(int level) => level switch
    {
        128 => 32,
        192 => 48,
        256 => 64,
        _ => throw new ArgumentException(Ec001InvalidLevel, nameof(level))
    };

    /// <summary>
    /// Проверяет установку старшего бита 2l-битного слова: 2^(2l-1) &lt; v &lt; 2^(2l).
    /// </summary>
    internal static bool HasTopBit(ReadOnlySpan<byte> value)
        => value.Length > 0 && (value[^1] & 0x80) != 0;

    /// <summary>
    /// Сравнивает два беззнаковых little-endian числа: -1, 0 или 1.
    /// </summary>
    internal static int CompareLittleEndian(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        int length = Math.Max(left.Length, right.Length);
        for (int i = length - 1; i >= 0; i--)
        {
            int l = i < left.Length ? left[i] : 0;
            int r = i < right.Length ? right[i] : 0;
            if (l != r)
                return l.CompareTo(r);
        }

        return 0;
    }

    /// <summary>Проверяет, что все байты little-endian числа равны нулю.</summary>
    internal static bool IsZero(ReadOnlySpan<byte> value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] != 0)
                return false;
        }

        return true;
    }

    /// <summary>
    /// Увеличивает 8-байтное little-endian число на 1 по модулю 2^64
    /// (СТБ 34.101.45-2013, п. 6.1.3: FF…FF переходит в 00…00).
    /// </summary>
    internal static void AddOneLe64(Span<byte> value)
    {
        if (value.Length != 8)
            throw new ArgumentException(Ec004InvalidSeedLength, nameof(value));

        for (int i = 0; i < 8; i++)
        {
            value[i]++;
            if (value[i] != 0)
                break;
        }
    }
}
