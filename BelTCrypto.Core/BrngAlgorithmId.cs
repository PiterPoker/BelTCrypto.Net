namespace BelTCrypto.Core;

/// <summary>
/// Идентификаторы алгоритмов brng (СТБ 34.101.47-2017, Приложение Б, модуль brng-module-v2.asn).
/// Значение перечисления совпадает с номером последнего компонента OID.
/// </summary>
public enum BrngAlgorithmId
{
    /// <summary>hmac-hspec (OID 1.2.112.0.2.0.34.101.47.11).</summary>
    HmacHspec = 11,

    /// <summary>hmac-hbelt (OID 1.2.112.0.2.0.34.101.47.12).</summary>
    HmacHbelt = 12,

    /// <summary>brng-ctr-hspec (OID 1.2.112.0.2.0.34.101.47.21).</summary>
    BrngCtrHspec = 21,

    /// <summary>brng-ctr-hbelt (OID 1.2.112.0.2.0.34.101.47.22).</summary>
    BrngCtrHbelt = 22,

    /// <summary>brng-ctr-stb11761 (OID 1.2.112.0.2.0.34.101.47.23).</summary>
    BrngCtrStb11761 = 23,

    /// <summary>brng-hmac-hspec (OID 1.2.112.0.2.0.34.101.47.31).</summary>
    BrngHmacHspec = 31,

    /// <summary>brng-hmac-hbelt (OID 1.2.112.0.2.0.34.101.47.32).</summary>
    BrngHmacHbelt = 32,

    /// <summary>hotp-hspec (OID 1.2.112.0.2.0.34.101.47.111).</summary>
    HotpHspec = 111,

    /// <summary>hotp-hbelt (OID 1.2.112.0.2.0.34.101.47.112).</summary>
    HotpHbelt = 112,

    /// <summary>totp-hspec (OID 1.2.112.0.2.0.34.101.47.121).</summary>
    TotpHspec = 121,

    /// <summary>totp-hbelt (OID 1.2.112.0.2.0.34.101.47.122).</summary>
    TotpHbelt = 122,

    /// <summary>ocra-hspec (OID 1.2.112.0.2.0.34.101.47.131).</summary>
    OcraHspec = 131,

    /// <summary>ocra-hbelt (OID 1.2.112.0.2.0.34.101.47.132).</summary>
    OcraHbelt = 132,
}
