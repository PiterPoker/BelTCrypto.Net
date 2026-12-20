using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Core.Factories;

/// <summary>
/// Фабрика сервиса генерации ключевых пар и проверки открытых ключей bign
/// (СТБ 34.101.45-2013, п. 6.2.2 bign-genkeypair, п. 6.2.3 bign-valpubkey).
/// </summary>
public static class BignKeyServiceFactory
{
    /// <summary>
    /// Создаёт новый экземпляр сервиса ключей с системным криптографическим
    /// источником случайности (<c>RandomNumberGenerator.Fill</c>).
    /// </summary>
    public static IBignKeyService Create() => new BignKeyService();

    /// <summary>
    /// Создаёт новый экземпляр сервиса ключей с пользовательским источником
    /// случайности (СТБ 34.101.45-2013, п. 5.4).
    /// </summary>
    /// <param name="randomFill">Обработчик заполнения буфера равномерно распределёнными случайными байтами.</param>
    /// <exception cref="ArgumentNullException">Обработчик источника случайности не задан (KEY-004).</exception>
    public static IBignKeyService Create(BignRandomFillHandler randomFill) => new BignKeyService(randomFill);
}
