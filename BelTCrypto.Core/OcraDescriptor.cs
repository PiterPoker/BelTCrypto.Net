namespace BelTCrypto.Core;

/// <summary>
/// Неизменяемый описатель D алгоритма генерации одноразовых паролей в режиме OCRA
/// (СТБ 34.101.47-2017, Приложение А, otp-ocra). Создаётся парсингом и валидацией
/// строки формата "OCRA-1:HOTP-HBELT-d:[C-]Qfq[-Pp][-Ss][-Ttg]".
/// </summary>
public sealed class OcraDescriptor
{
    private OcraDescriptor(string raw, int digits, bool hasCounter, char challengeAlphabet, int challengeMaxLength,
        string? passwordHashName, int sessionIdLength, char timeStepUnits, int timeStepValue)
    {
        Raw = raw;
        Digits = digits;
        HasCounter = hasCounter;
        HasPasswordHash = passwordHashName is not null;
        HasSessionId = sessionIdLength != 0;
        HasTimestamp = timeStepValue != 0;
        ChallengeAlphabet = challengeAlphabet;
        ChallengeMaxLength = challengeMaxLength;
        PasswordHashName = passwordHashName;
        SessionIdLength = sessionIdLength;
        TimeStepUnits = timeStepUnits;
        TimeStepValue = timeStepValue;
    }

    /// <summary>Исходная строка описателя D.</summary>
    public string Raw { get; }

    /// <summary>Количество цифр d в пароле, d ∈ {4..9}.</summary>
    public int Digits { get; }

    /// <summary>Включён ли счётчик C в состав входных данных.</summary>
    public bool HasCounter { get; }

    /// <summary>Подано ли на вход хэш-значение P статического пароля.</summary>
    public bool HasPasswordHash { get; }

    /// <summary>Подан ли на вход идентификатор S сеанса.</summary>
    public bool HasSessionId { get; }

    /// <summary>Подана ли на вход округлённая отметка T времени.</summary>
    public bool HasTimestamp { get; }

    /// <summary>Код алфавита запроса Q: 'A' (буквенно-цифровой), 'N' (цифровой) или 'H' (шестнадцатеричный).</summary>
    public char ChallengeAlphabet { get; }

    /// <summary>Максимальная длина запроса Q в октетах, q ∈ [4..64].</summary>
    public int ChallengeMaxLength { get; }

    /// <summary>Имя функции хэширования h1 пароля (непустое при <see cref="HasPasswordHash"/>; только «HBELT»).</summary>
    public string? PasswordHashName { get; }

    /// <summary>Длина идентификатора сеанса S в октетах, s ∈ [1..512] (0 при отсутствии флага S).</summary>
    public int SessionIdLength { get; }

    /// <summary>Код единиц шага времени: 'S' (секунды), 'M' (минуты) или 'H' (часы) ('\0' при отсутствии флага T).</summary>
    public char TimeStepUnits { get; }

    /// <summary>Значение шага времени: 1..59 (S/M) или 1..48 (H) (0 при отсутствии флага T).</summary>
    public int TimeStepValue { get; }

    /// <summary>
    /// Разбирает и валидирует строковый описатель D формата "OCRA-1:HOTP-HBELT-d:[C-]Qfq[-Pp][-Ss][-Ttg]"
    /// (СТБ 34.101.47, Приложение А, otp-ocra).
    /// </summary>
    /// <param name="descriptor">Строка описателя D.</param>
    /// <exception cref="ArgumentNullException">Описатель не задан.</exception>
    /// <exception cref="ArgumentException">Нарушен формат описателя или выход за допустимые границы параметров.</exception>
    public static OcraDescriptor Create(string descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        if (descriptor.Length == 0)
            throw new ArgumentException("Описатель D не должен быть пустым.", nameof(descriptor));

        // Разбиение на префикс "OCRA-1" и остальную часть "HOTP-h-d-[C-]Qfq[-Pp][-Ss][-Ttg]"
        // (между d и необязательным C используется двоеточие, остальные части разделяются дефисами).
        int colon = descriptor.IndexOf(':');
        if (colon < 0 || descriptor[..colon] != "OCRA-1")
            throw new ArgumentException("Описатель D должен начинаться с «OCRA-1:».", nameof(descriptor));

        string[] parts = descriptor[(colon + 1)..].Replace(':', '-').Split('-');
        if (parts.Length < 3 || parts[0] != "HOTP")
            throw new ArgumentException("Описатель D должен иметь вид «OCRA-1:HOTP-h-d:...».", nameof(descriptor));

        // h ← Name(h); поддерживается только belt-hash (BRNG-012).
        string hashName = parts[1];
        if (hashName != "HBELT")
            throw new ArgumentException("Поддерживается только имя хэш-функции «HBELT».", nameof(descriptor));

        // d — цифра из множества {4, 5, ..., 9}.
        if (parts[2].Length != 1 || parts[2][0] is < '4' or > '9')
            throw new ArgumentException("Количество цифр d описателя должно быть цифрой из множества {4..9}.", nameof(descriptor));
        int digits = parts[2][0] - '0';

        int index = 3;
        bool hasCounter = false;
        if (index < parts.Length && parts[index] == "C")
        {
            hasCounter = true;
            index++;
        }

        // Обязательная часть Qfq: код алфавита f и максимальная длина q из {04..64}.
        if (index >= parts.Length || parts[index].Length != 4 || parts[index][0] != 'Q')
            throw new ArgumentException("Описатель D должен содержать обязательную часть «Qfq».", nameof(descriptor));
        char alphabet = parts[index][1];
        if (alphabet is not ('A' or 'N' or 'H'))
            throw new ArgumentException("Код алфавита запроса должен быть A, N или H.", nameof(descriptor));
        if (!TryParseFixed(parts[index][2..], 2, out int maxLength) || maxLength is < 4 or > 64)
            throw new ArgumentException("Максимальная длина запроса q должна быть строкой из множества {04..64}.", nameof(descriptor));
        index++;

        string? passwordHashName = null;
        int sessionIdLength = 0;
        char timeStepUnits = '\0';
        int timeStepValue = 0;

        for (; index < parts.Length; index++)
        {
            string part = parts[index];
            if (part.Length < 2)
                throw new ArgumentException("Некорректный фрагмент описателя D.", nameof(descriptor));
            switch (part[0])
            {
                case 'P':
                    if (passwordHashName is not null)
                        throw new ArgumentException("Фрагмент «Pp» описателя не должен повторяться.", nameof(descriptor));
                    passwordHashName = part[1..];
                    if (passwordHashName != "HBELT")
                        throw new ArgumentException("Поддерживается только имя хэш-функции «HBELT».", nameof(descriptor));
                    break;
                case 'S':
                    if (sessionIdLength != 0)
                        throw new ArgumentException("Фрагмент «Ss» описателя не должен повторяться.", nameof(descriptor));
                    if (!TryParseFixed(part[1..], 3, out sessionIdLength) || sessionIdLength is < 1 or > 512)
                        throw new ArgumentException("Длина идентификатора сеанса s должна быть строкой из множества {001..512}.", nameof(descriptor));
                    break;
                case 'T':
                    if (timeStepValue != 0)
                        throw new ArgumentException("Фрагмент «Ttg» описателя не должен повторяться.", nameof(descriptor));
                    char units = part[^1];
                    if (units is not ('S' or 'M' or 'H'))
                        throw new ArgumentException("Код единиц шага времени должен быть S, M или H.", nameof(descriptor));
                    string valuePart = part[1..^1];
                    if (!TryParseFixed(valuePart, valuePart.Length, out timeStepValue) || timeStepValue < 1 ||
                        (units == 'H' ? timeStepValue > 48 : timeStepValue > 59))
                        throw new ArgumentException("Шаг времени t должен быть из множества {01..59} (S/M) или {01..48} (H).", nameof(descriptor));
                    timeStepUnits = units;
                    break;
                default:
                    throw new ArgumentException("Неизвестный фрагмент описателя D.", nameof(descriptor));
            }
        }

        return new OcraDescriptor(descriptor, digits, hasCounter, alphabet, maxLength,
            passwordHashName, sessionIdLength, timeStepUnits, timeStepValue);
    }

    // Парсинг строки из десятичных цифр строго заданной длины.
    private static bool TryParseFixed(string value, int length, out int result)
    {
        result = 0;
        if (value.Length != length || value.Length == 0)
            return false;
        foreach (char c in value)
        {
            if (c is < '0' or > '9')
                return false;
            result = result * 10 + (c - '0');
        }
        return true;
    }
}
