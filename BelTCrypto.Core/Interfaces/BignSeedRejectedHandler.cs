namespace BelTCrypto.Core.Interfaces;

/// <summary>
/// Уведомление об отбраковке текущего значения seed при генерации параметров
/// эллиптической кривой bign-genec (СТБ 34.101.45-2013, п. 6.1.3, шаги 5 и 7).
/// </summary>
/// <param name="rejectedSeed">Отклонённое значение seed (little-endian, 8 байт).</param>
/// <param name="attempt">Порядковый номер попытки (начиная с 1).</param>
public delegate void BignSeedRejectedHandler(ReadOnlySpan<byte> rejectedSeed, int attempt);
