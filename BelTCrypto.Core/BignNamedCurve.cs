namespace BelTCrypto.Core;

/// <summary>
/// Идентификаторы стандартных именованных эллиптических кривых bign
/// (СТБ 34.101.45-2013, Приложение Б).
/// </summary>
public enum BignNamedCurve
{
    /// <summary>bign-curve256v1: l = 128, OID 1.2.112.0.2.0.34.101.45.3.1 (таблица Б.1).</summary>
    Curve256V1 = 1,

    /// <summary>bign-curve384v1: l = 192, OID 1.2.112.0.2.0.34.101.45.3.2 (таблица Б.2).</summary>
    Curve384V1 = 2,

    /// <summary>bign-curve512v1: l = 256, OID 1.2.112.0.2.0.34.101.45.3.3 (таблица Б.3).</summary>
    Curve512V1 = 3
}
