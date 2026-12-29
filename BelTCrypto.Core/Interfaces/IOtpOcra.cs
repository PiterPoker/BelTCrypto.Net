namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Интерфейс генерации одноразовых паролей в режиме OCRA (СТБ 34.101.47-2017, Приложение А, otp-ocra).
/// </summary>
public interface IOtpOcra
{
    /// <summary>
    /// Генерирует одноразовый пароль R в режиме OCRA (СТБ 34.101.47, Приложение А, otp-ocra):
    /// R = otp-dt(d, HMAC(K, X)), где X = D‖0x00 [‖⟨C⟩₆₄] ‖Q‖0^(1024−|Q|) [‖P] [‖S] [‖⟨T⟩₆₄].
    /// </summary>
    /// <param name="key">Секретный ключ K, непустая октетная строка.</param>
    /// <param name="descriptor">Описатель D, задающий состав и форматы входных параметров.</param>
    /// <param name="challenge">Запрос Q: от 4 до 64 октетов в алфавите описателя.</param>
    /// <param name="counter">Счётчик C; подаётся тогда и только тогда, когда описатель содержит флаг C.</param>
    /// <param name="passwordHash">Хэш-значение P статического пароля; подаётся при флаге P.</param>
    /// <param name="sessionId">Идентификатор S сеанса; подаётся при флаге S, длина равна длине из описателя.</param>
    /// <param name="timestamp">Округлённая отметка T; подаётся при флаге T.</param>
    /// <returns>Строка из ровно Digits десятичных цифр (с ведущими нулями).</returns>
    string Generate(ReadOnlySpan<byte> key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);
}
