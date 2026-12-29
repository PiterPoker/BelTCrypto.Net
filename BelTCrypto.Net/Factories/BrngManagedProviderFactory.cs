using BelTCrypto.Core.Factories;
using BelTCrypto.Net.Interfaces;
using BelTCrypto.Net.Providers;

namespace BelTCrypto.Net.Factories;

/// <summary>
/// Фабрика управляемых провайдеров brng (PRNG-CTR, PRNG-HMAC, HMAC) — единственная точка их создания.
/// Core-алгоритмы создаются один раз на провайдер через Core-фабрики.
/// </summary>
public static class BrngManagedProviderFactory
{
    public static IManagedBrngCtrProvider CreateCtrProvider()
    {
        return new ManagedBrngCtrProvider(BrngCtrFactory.Create());
    }

    public static IManagedBrngHmacPrngProvider CreateHmacPrngProvider()
    {
        return new ManagedBrngHmacPrngProvider(BrngHmacPrngFactory.Create());
    }

    public static IManagedBrngHmacProvider CreateHmacProvider()
    {
        return new ManagedBrngHmacProvider(BrngHmacFactory.Create());
    }
}
