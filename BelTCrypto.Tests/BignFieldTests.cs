using System.Numerics;
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
using BelTCrypto.Core.Interfaces;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Арифметика конечного поля F_p для механизмов bign (СТБ 34.101.45-2013, п. 5.3)")]
public class BignFieldTests
{
    // П. 4.2.4 (стандартные кривые, Прил. Б): p = 2^256 - 189, 2^384 - 317, 2^512 - 569
    private static readonly byte[] P256 = BignHex.Repeat(0x43, 0xFF, 32);
    private static readonly byte[] P384 = BignHex.Repeat(0xC3, 0xFE, 48);
    private static readonly byte[] P512 = BignHex.Repeat(0xC7, 0xFD, 64);

    [Test]
    [Description("AC-1: валидные модули трёх уровней создаются")]
    public void Create_ValidModuli_AllLevels()
    {
        Assert.Multiple(() =>
        {
            Assert.That(BignFieldFactory.Create(P256).ModulusLengthBits, Is.EqualTo(256));
            Assert.That(BignFieldFactory.Create(P384).ModulusLengthBits, Is.EqualTo(384));
            Assert.That(BignFieldFactory.Create(P512).ModulusLengthBits, Is.EqualTo(512));
        });
    }

    [Test]
    [Description("AC-1: невалидная длина модуля отклоняется")]
    public void Create_InvalidLength_Throws()
    {
        byte[] empty = [];
        byte[] shortModulus = new byte[31];
        byte[] longModulus = new byte[33];
        Array.Copy(P256, shortModulus, 31);
        Array.Copy(P256, longModulus, 32);

        Assert.Multiple(() =>
        {
            Assert.That(() => BignFieldFactory.Create(empty), Throws.ArgumentException);
            Assert.That(() => BignFieldFactory.Create(shortModulus), Throws.ArgumentException);
            Assert.That(() => BignFieldFactory.Create(longModulus), Throws.ArgumentException);
        });
    }

    [Test]
    [Description("AC-1: модуль, не сравнимый с 3 по модулю 4, отклоняется")]
    public void Create_NotCongruent3Mod4_Throws()
    {
        // 2^256 - 187 ≡ 1 (mod 4)
        byte[] p = BignHex.Repeat(0x45, 0xFF, 32);

        ArgumentException ex = Assert.Throws<ArgumentException>(() => BignFieldFactory.Create(p))!;
        Assert.That(ex.Message, Does.Contain("сравнимым с 3 по модулю 4"));
    }

    [Test]
    [Description("AC-1: непростой модуль отклоняется")]
    public void Create_CompositeModulus_Throws()
    {
        byte[] composite = Enumerable.Repeat((byte)0xFF, 32).ToArray(); // 2^256 - 1 делится на 3

        Assert.That(() => BignFieldFactory.Create(composite), Throws.ArgumentException);
    }

    [Test]
    [Description("AC-1: сообщение об ошибке на русском и с причиной")]
    public void Create_Invalid_ErrorMessageIsRussian()
    {
        byte[] p = BignHex.Repeat(0x45, 0xFF, 32);

        ArgumentException ex = Assert.Throws<ArgumentException>(() => BignFieldFactory.Create(p))!;
        Assert.That(ex.Message, Does.Contain("Модуль p должен быть простым числом"));
    }

    [Test]
    [Description("AC-2: свойства арифметики F_p на всех трёх уровнях (справочная проверка через BigInteger)")]
    public void FieldOperations_MatchBigIntegerReference([Values(32, 48, 64)] int operandBytes)
    {
        byte[] pBytes = operandBytes switch
        {
            32 => P256,
            48 => P384,
            _ => P512,
        };
        IBignField field = BignFieldFactory.Create(pBytes);
        BigInteger p = new(pBytes, isUnsigned: true, isBigEndian: false);

        var random = new Random(20261218);
        for (int round = 0; round < 20; round++)
        {
            BigInteger x = RandomElement(random, p, operandBytes);
            BigInteger y = RandomElement(random, p, operandBytes);

            Assert.Multiple(() =>
            {
                AssertResult(field, operandBytes, (a, b, w) => field.Add(a, b, w), (x + y) % p, x, y);
                AssertResult(field, operandBytes, (a, b, w) => field.Sub(a, b, w), Mod(x - y, p), x, y);
                AssertResult(field, operandBytes, (a, b, w) => field.Mul(a, b, w), x * y % p, x, y);
                AssertResult(field, operandBytes, (a, b, w) => field.Negate(a, w), x.IsZero ? BigInteger.Zero : p - x, x, y);

                if (!x.IsZero)
                {
                    BigInteger inv = BigInteger.ModPow(x, p - 2, p);
                    AssertResult(field, operandBytes, (a, b, w) => field.Invert(a, w), inv, x, y);
                    // a * a^{-1} = 1
                    Assert.That(x * inv % p, Is.EqualTo(BigInteger.One));
                }
            });
        }
    }

    [Test]
    [Description("AC-2: результат всегда в [0, p-1]")]
    public void Add_ResultInRange()
    {
        IBignField field = BignFieldFactory.Create(P256);
        byte[] x = BignHex.Repeat(0x42, 0xFF, 32); // p - 1
        byte[] one = new byte[32];
        one[0] = 1;
        byte[] sum = new byte[32];

        field.Add(x, one, sum);
        Assert.That(sum, Is.EqualTo(new byte[32]));
    }

    [Test]
    [Description("FIELD-002: инверсия ноля — деление на ноль в F_p")]
    public void Invert_Zero_Throws()
    {
        IBignField field = BignFieldFactory.Create(P256);
        byte[] zero = new byte[32];
        byte[] w = new byte[32];

        ArgumentException ex = Assert.Throws<ArgumentException>(() => field.Invert(zero, w))!;
        Assert.That(ex.Message, Does.Contain("Деление на ноль в поле F_p"));
    }

    [Test]
    [Description("ARG-001: неверная длина операнда отклоняется")]
    public void Operations_WrongOperandLength_Throws()
    {
        IBignField field = BignFieldFactory.Create(P256);
        byte[] shortOperand = new byte[16];
        byte[] other = new byte[32];
        byte[] w = new byte[32];

        Assert.Throws<ArgumentException>(() => field.Add(shortOperand, other, w));
    }

    [Test]
    [Description("AC-3: квадратный корень из квадрачного вычета")]
    public void Sqrt_QuadraticResidue_ReturnsRoot()
    {
        IBignField field = BignFieldFactory.Create(P256);
        var random = new Random(45);
        byte[] x = new byte[32];
        random.NextBytes(x);
        byte[] square = new byte[32];
        byte[] root = new byte[32];

        field.Mul(x, x, square);
        bool found = field.Sqrt(square, root);

        Assert.Multiple(() =>
        {
            Assert.That(found, Is.True);
            Assert.That(field.IsQuadraticResidue(square), Is.True);
        });

        byte[] check = new byte[32];
        field.Mul(root, root, check);
        Assert.That(check, Is.EqualTo(square));
    }

    [Test]
    [Description("AC-3: корень из неквадратичного вычета отклоняется")]
    public void Sqrt_NonResidue_ReturnsFalse()
    {
        IBignField field = BignFieldFactory.Create(P256);
        var random = new Random(99);
        byte[] candidate = new byte[32];
        byte[] root = new byte[32];

        // Ищем элемент, не являющийся квадратичным вычетом
        byte[] one = new byte[32];
        one[0] = 1;
        do
        {
            random.NextBytes(candidate);
            field.Reduce(candidate, candidate);
        }
        while (field.IsQuadraticResidue(candidate));

        Assert.That(field.Sqrt(candidate, root), Is.False);
    }

    [Test]
    [Description("Reduce: приведение удвоенной длины по модулю p")]
    public void Reduce_DoubleWidthOperand_MatchesBigInteger()
    {
        IBignField field = BignFieldFactory.Create(P256);
        var random = new Random(11);
        byte[] x = new byte[64];
        random.NextBytes(x);
        byte[] w = new byte[32];

        field.Reduce(x, w);

        BigInteger p = new(P256, isUnsigned: true, isBigEndian: false);
        BigInteger expected = new BigInteger(x, isUnsigned: true, isBigEndian: false) % p;
        Assert.That(new BigInteger(w, isUnsigned: true, isBigEndian: false), Is.EqualTo(expected));
    }

    [Test]
    [Description("Reduce: выходной буфер неверной длины отклоняется")]
    public void Reduce_WrongOutputLength_Throws()
    {
        IBignField field = BignFieldFactory.Create(P256);
        byte[] x = new byte[32];
        byte[] w = new byte[16];

        Assert.Throws<ArgumentException>(() => field.Reduce(x, w));
    }

    [Test]
    [Description("BR-7: детерминированность — одинаковые входы дают побитово идентичные результаты")]
    public void Operations_DeterministicAcrossContexts()
    {
        IBignField field1 = BignFieldFactory.Create(P256);
        IBignField field2 = BignFieldFactory.Create(P256);
        var random = new Random(20261218);
        byte[] x = new byte[32];
        byte[] y = new byte[32];
        random.NextBytes(x);
        random.NextBytes(y);
        byte[] w1 = new byte[32];
        byte[] w2 = new byte[32];

        Assert.Multiple(() =>
        {
            field1.Add(x, y, w1);
            field2.Add(x, y, w2);
            Assert.That(w1, Is.EqualTo(w2), "Add");

            field1.Mul(x, y, w1);
            field2.Mul(x, y, w2);
            Assert.That(w1, Is.EqualTo(w2), "Mul");

            field1.Sub(x, y, w1);
            field2.Sub(x, y, w2);
            Assert.That(w1, Is.EqualTo(w2), "Sub");
        });
    }

    [Test]
    [Description("Эталон п. 4.2.4: арифметика в F_7")]
    public void Field_F7_MatchesStandardExample()
    {
        // Пример стандарта: 4 + 5 = 2, 4 * 5 = 6, 4 - 5 = 6, 4 / 5 = 5
        var field = new BignField(new BigInteger(7));

        byte[] W(int v) => [(byte)v];
        byte[] w = new byte[1];

        Assert.Multiple(() =>
        {
            field.Add(W(4), W(5), w);
            Assert.That(w[0], Is.EqualTo(2), "4 + 5 mod 7");

            field.Mul(W(4), W(5), w);
            Assert.That(w[0], Is.EqualTo(6), "4 * 5 mod 7");

            field.Sub(W(4), W(5), w);
            Assert.That(w[0], Is.EqualTo(6), "4 - 5 mod 7");

            field.Invert(W(5), w);
            Assert.That(w[0], Is.EqualTo(3), "5^{-1} mod 7");

            field.Mul(W(4), w, w);
            Assert.That(w[0], Is.EqualTo(5), "4 / 5 mod 7");
        });
    }

    [Test]
    [Description("TASK-009: little-endian результат обязан полностью перезаписывать выходной буфер, включая старшие нулевые байты")]
    public void ToLittleEndian_ShortValue_ClearsEntireDestination([Values(32, 48, 64)] int operandBytes)
    {
        byte[] destination = Enumerable.Repeat((byte)0xA5, operandBytes).ToArray();

        BignMath.ToLittleEndian(BigInteger.One, destination);

        byte[] expected = new byte[operandBytes];
        expected[0] = 1;
        Assert.That(destination, Is.EqualTo(expected));
    }

    [Test]
    [Description("TASK-009: операнды арифметики F_p обязаны принадлежать диапазону [0, p-1]")]
    public void Add_NonCanonicalOperand_Throws()
    {
        IBignField field = BignFieldFactory.Create(P256);
        byte[] zero = new byte[32];
        byte[] output = new byte[32];

        Assert.Throws<ArgumentException>(() => field.Add(P256, zero, output));
    }

    private static void AssertResult(
        IBignField field, int bytes, Action<byte[], byte[], byte[]> operation,
        BigInteger expected, BigInteger x, BigInteger y)
    {
        byte[] a = new byte[bytes];
        byte[] b = new byte[bytes];
        byte[] w = new byte[bytes];
        ToBytes(x, a);
        ToBytes(y, b);

        operation(a, b, w);

        Assert.That(new BigInteger(w, isUnsigned: true, isBigEndian: false), Is.EqualTo(expected));
    }

    private static BigInteger RandomElement(Random random, BigInteger p, int bytes)
    {
        byte[] buffer = new byte[bytes];
        BigInteger value;
        do
        {
            random.NextBytes(buffer);
            value = new BigInteger(buffer, isUnsigned: true, isBigEndian: false);
        }
        while (value >= p);
        return value;
    }

    private static void ToBytes(BigInteger value, byte[] destination)
        => value.TryWriteBytes(destination, out _, isUnsigned: true, isBigEndian: false);

    private static BigInteger Mod(BigInteger x, BigInteger p) => ((x % p) + p) % p;
}
