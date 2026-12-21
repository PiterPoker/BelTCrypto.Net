namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Обработчик источника случайности для алгоритмов bign (СТБ 34.101.45-2013, п. 5.4).
/// Обязан полностью заполнить буфер назначения равномерно распределёнными случайными байтами.
/// </summary>
/// <param name="destination">Буфер назначения длиной n = 2l / 8 байт для записи случайных данных.</param>
public delegate void BignRandomFillHandler(Span<byte> destination);
