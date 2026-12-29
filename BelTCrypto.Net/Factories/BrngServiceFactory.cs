using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Services;

namespace BelTCrypto.Net.Factories;

/// <summary>
/// Фабрика сервисов генерации псевдослучайных чисел с ротацией/reseeding — единственная точка их создания.
/// </summary>
public static class BrngServiceFactory
{
    public static BrngCtrCryptoService CreateCtrService()
    {
        return new BrngCtrCryptoService(BrngCtrFactory.Create());
    }

    public static BrngHmacPrngCryptoService CreateHmacPrngService()
    {
        return new BrngHmacPrngCryptoService(BrngHmacPrngFactory.Create());
    }
}
