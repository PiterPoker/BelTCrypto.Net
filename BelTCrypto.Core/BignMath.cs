using System.Numerics;

namespace BelTCrypto.Core;

/// <summary>
/// Низкоуровневые операции большой целочисленной арифметики для механизмов bign
/// (СТБ 34.101.45-2013).
/// </summary>
internal static class BignMath
{
    /// <summary>Малые простые числа: отсечение и базы теста Миллера-Рабина.</summary>
    private static readonly int[] SmallPrimes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

    /// <summary>Приведение к представителю [0, p - 1].</summary>
    internal static BigInteger Mod(BigInteger x, BigInteger p) => ((x % p) + p) % p;

    /// <summary>
    /// Проверка простоты: отсечение малыми простыми + Миллер-Рабин с 12 базами.
    /// Вероятность ошибки меньше 4^(-12).
    /// </summary>
    internal static bool IsProbablePrime(BigInteger n)
    {
        if (n < 2) return false;

        foreach (int prime in SmallPrimes)
        {
            if (n == prime) return true;
            if (n % prime == 0) return false;
        }

        // n - 1 = d * 2^s
        BigInteger d = n - 1;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            s++;
        }

        foreach (int prime in SmallPrimes)
        {
            BigInteger a = new(prime);
            BigInteger x = BigInteger.ModPow(a, d, n);
            if (x.IsOne || x == n - 1) continue;

            bool composite = true;
            for (int r = 1; r < s; r++)
            {
                x = x * x % n;
                if (x == n - 1)
                {
                    composite = false;
                    break;
                }
            }

            if (composite) return false;
        }

        return true;
    }

    /// <summary>
    /// Квадратный корень в F_p при p ≡ 3 (mod 4): sqrt(u) = u^((p + 1) / 4) mod p (п. 5.3).
    /// Вызывающий код обязан проверить, что u — квадратичный вычет.
    /// </summary>
    internal static BigInteger Sqrt(BigInteger u, BigInteger p, BigInteger pPlus1Over4)
        => BigInteger.ModPow(u, pPlus1Over4, p);

    /// <summary>Символ Лежандра: 0, 1 или p - 1.</summary>
    internal static BigInteger Legendre(BigInteger u, BigInteger p, BigInteger pMinus1Over2)
        => BigInteger.ModPow(u, pMinus1Over2, p);

    /// <summary>Чтение little-endian октетной строки в беззнаковое число.</summary>
    internal static BigInteger FromLittleEndian(ReadOnlySpan<byte> value)
        => new(value, isUnsigned: true, isBigEndian: false);

    /// <summary>Запись числа в little-endian октетную строку фиксированной длины.</summary>
    internal static void ToLittleEndian(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        value.TryWriteBytes(destination, out _, isUnsigned: true, isBigEndian: false);
    }
}
