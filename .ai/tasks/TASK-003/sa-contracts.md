# TASK-003 — sa-contracts.md — Параметры кривых и управление ключами bign (раздел 6 СТБ 34.101.45-2013)

**Входные документы:** `.ai/tasks/TASK-003/ba-spec.md` (14 AC), `.ai/tasks/TASK-003/concept.md`, `.ai/tasks/TASK-002/sa-contracts.md`, `.ai/tasks/TASK-002/arch-plan.md`, `.ai/tasks/TASK-002/summary.md`.
**Нормативный источник:** СТБ 34.101.45-2013 (`docs/bign-spec296.pdf`), п. 6.1.2–6.1.4, 6.2.2–6.2.3, 6.3.3, Приложения Б и Г (включая «Поправку к официальной редакции 1» для таблицы Г.7).

---

## 1. Системный контекст и интеграции

- **Размещение модуля:** проект `BelTCrypto.Core` (только BCL, без внешних зависимостей). Публичные интерфейсы — в пространстве имён `BelTCrypto.Core.Interfaces`, статические фабрики — в `BelTCrypto.Core.Factories`, неизменяемые модели данных и делегаты — в `BelTCrypto.Core`. Конкретные классы реализаций — `internal`. Модульные и векторные тесты — в проекте `BelTCrypto.Tests` (NUnit 4, доступ к `internal`-членам через существующий `[assembly: InternalsVisibleTo("BelTCrypto.Tests")]`).
- **Слой `BelTCrypto.Net`:** не изменяется. Маскированное хранение ключей (`SecureCryptoKey`) и управление квотами остаются за рамками TASK-003.
- **Переиспользуемые компоненты ядра:**
  - `IBignField` / `BignFieldFactory.Create(ReadOnlySpan<byte> p)` — арифметика `F_p`: `Add`, `Sub`, `Mul`, `Reduce` (принимает до `2n` байт, что покрывает 64-байтную строку `B`), `Negate`, `Invert`, `Sqrt` (`x^((p+1)/4) mod p`), `IsQuadraticResidue` (возвращает `true` для `0` — см. ограничение в §4.2).
  - `IBignCurve` / `BignCurveFactory.Create(IBignField field, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)` — `IsOnCurve`, `Add`, `Double`, `MultiplyScalar` (внутренне якобиановы координаты, одна инверсия на результат).
  - `BignMath` (`internal static`) — преобразование little-endian ↔ `BigInteger`, вероятностная проверка простоты `IsProbablePrime` (отсечение малыми простыми + Миллер—Рабин с 12 базами).
  - `IBelTHash` / `BelTHashFactory.Create()` — `ComputeHash(ReadOnlySpan<byte> x, Span<byte> y)`, всегда 32 байта (256 бит).
  - `IBelTBlock` / `BelTBlockFactory.Create()` — `Encrypt(x, k, y)`, блок 16 байт, ключ `θ` 32 байта.
  - `IBelTWideBlock` / `BelTBlockFactory.CreateWide()` — `Encrypt(x, k, y)`, `2n` раундов широкого блока `belt-wbl` (СТБ 34.101.31, п. 6.7.3). Используется как эталон эквивалентности в тестах AC-12; для основного цикла `bign-genk` требуется сквозной счётчик раундов `i` (см. §4.6).
- **Особенности существующего ядра TASK-002, учитываемые контрактом:**
  - `BignCurve.IsOnCurve(x, y)` при неверной длине координат или значениях `x ≥ p` / `y ≥ p` возвращает `false`, а не выбрасывает исключение. Поэтому различение «ошибка формата буфера» (`ArgumentException`) и «математически некорректная точка» (`false`) выполняется на сервисном уровне TASK-003 до обращения к `IBignCurve`.
  - `BignCurve.MultiplyScalar` проверяет лишь ненулевую длину скаляра и принадлежность точки кривой; строгую проверку длины `d = n` байт и диапазона `1 ≤ d ≤ q − 1` выполняет `IBignKeyService`.
  - `BignCurveFactory.Create` выбрасывает `ArgumentException` («Кривая сингулярна…») при `4a³ + 27b² ≡ 0 (mod p)`. В `bign-valec` эта ситуация является штатным отрицательным результатом (`false`), поэтому проверка дискриминанта и построение контекста кривой внутри `Validate` не должны пропускать исключение наружу.
- **Потребители:**
  - **TASK-005 (`bign-sign` / `bign-verify`):** получает параметры кривой, `IBignKeyService` (вычисление `Q = d·G`, проверка открытых ключей) и `IBignNonceGenerator` (детерминированный `k` по `q`, `d`, `OID(h)`, `H`, `t`).
  - **TASK-006 (`bign-keytransport`):** использует `IBignKeyService` и `IBignNonceGenerator` для выработки эфемерного ключа `k` и точек `R = k·Q`, `Y = k·G`.
  - **TASK-007 / TASK-008 (ASN.1, интеграция):** используют `BignCurveParameters` (включая DER OID кривой) и `BignKeyPair`.
- **Потокобезопасность:** все сервисы и модели не хранят изменяемого состояния между вызовами. Встроенные параметры кривых инициализируются один раз (потокобезопасная ленивая инициализация) и далее только читаются; возвращаемые буферы недоступны для мутации извне. Параллельные вызовы методов сервисов из нескольких потоков безопасны. Источник случайности по умолчанию (`RandomNumberGenerator.Fill`) потокобезопасен; при внедрении пользовательского обработчика случайности потокобезопасность обеспечивает вызывающий код.
- **Детерминированность:** `bign-valec`, `bign-valpubkey`, детерминированное `Q = d·G` и `bign-genk` побитово детерминированы на всех платформах. `bign-genec` детерминирован при фиксированном обработчике `pointCounter` и начальном `seed`.
- **Производительность:** `bign-valec`, `bign-genkeypair`, `bign-valpubkey` на `bign-curve256v1` — менее 50 мс на типовом десктопе (без учёта внешнего подсчёта порядка `q`).

---

## 2. Синхронные контракты API

### 2.1. Общие соглашения по кодировке и длинам буферов

- Все целые числа передаются как **октетные строки little-endian** (СТБ 34.101.31). В публичных сигнатурах запрещены `System.Numerics.BigInteger`, `ReadOnlySpan<byte>` в качестве аргументов обобщённых делегатов `Func<...>`/`Action<...>` (в C# `Span<T>`/`ReadOnlySpan<T>` не могут быть аргументами обобщённых типов — для них вводятся именованные делегаты).
- Уровень стойкости `l ∈ {128, 192, 256}` бит. Длина операнда `n = 2l / 8 = l / 4` байт:

| `l` (бит) | `n = l / 4` (байт) | Публичный ключ `x ‖ y` (байт) | Блоков состояния `genk` `n_w = l / 64` | Раундов на цикл `2 · n_w` |
|---|---|---|---|---|
| 128 | 32 | 64 | 2 | 4 |
| 192 | 48 | 96 | 3 | 6 |
| 256 | 64 | 128 | 4 | 8 |

- Длина `seed` — строго 8 байт. Выходной хэш `belt-hash` (и ключ `θ` в `bign-genk`) — 32 байта. Встроенный DER OID `belt-hash` — 11 байт (`06092A7000020022651F51`). DER OID встроенных кривых — 12 байт.
- Выходные буферы `Span<byte>` заполняются полностью (включая старшие нулевые байты little-endian представления). При передаче `null` вместо ссылочного аргумента выбрасывается `ArgumentNullException`.

### 2.2. Перечисление именованных кривых `BignNamedCurve`

Пространство имён `BelTCrypto.Core`:

```csharp
public enum BignNamedCurve
{
    Curve256V1 = 1, // l = 128, 1.2.112.0.2.0.34.101.45.3.1
    Curve384V1 = 2, // l = 192, 1.2.112.0.2.0.34.101.45.3.2
    Curve512V1 = 3  // l = 256, 1.2.112.0.2.0.34.101.45.3.3
}
```

### 2.3. Реестр встроенных параметров `BignCurveParametersFactory`

Пространство имён `BelTCrypto.Core.Factories`. Возвращает неизменяемые `BignCurveParameters` с константами из `ba-spec.md` §5.2–5.4 (Прил. Б.1–Б.3).

```csharp
public static class BignCurveParametersFactory
{
    public static BignCurveParameters Get(BignNamedCurve curve);
    public static BignCurveParameters GetByName(string name);
    public static BignCurveParameters GetByOid(ReadOnlySpan<byte> derOid);
    public static bool TryGetByName(string name, out BignCurveParameters? parameters);
    public static bool TryGetByOid(ReadOnlySpan<byte> derOid, out BignCurveParameters? parameters);
}
```

- Поддерживаемые имена (без учёта регистра): `"bign-curve256v1"`, `"bign-curve384v1"`, `"bign-curve512v1"`.
- Поддерживаемые DER OID (12 байт, см. `ba-spec.md` §5.1):
  - `bign-curve256v1`: `060A2A7000020022652D0301`
  - `bign-curve384v1`: `060A2A7000020022652D0302`
  - `bign-curve512v1`: `060A2A7000020022652D0303`
- Методы `Get*` при неизвестном значении выбрасывают `ArgumentException` (`CURVE-001` / `CURVE-002` из §6). Методы `TryGet*` возвращают `false` без выброса исключения.
- Встроенные наборы при создании реестра проходят самопроверку `bign-valec` (включая `q·G = O`), чтобы гарантировать целостность зашитых констант.

### 2.4. Сервис параметров ЭК `IBignEcParametersService` (`bign-genec` / `bign-valec`)

Пространство имён `BelTCrypto.Core.Interfaces`; создание — через `BignEcParametersServiceFactory.Create()` в `BelTCrypto.Core.Factories`.

```csharp
public interface IBignEcParametersService
{
    BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        BignPointCountHandler pointCounter,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default);

    BignCurveParameters Generate(
        int level,
        ReadOnlySpan<byte> p,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> seed,
        ReadOnlySpan<byte> knownOrder,
        BignSeedRejectedHandler? onSeedRejected = null,
        CancellationToken cancellationToken = default);

    bool Validate(BignCurveParameters parameters);
}
```

- `Generate` (первая перегрузка) — полный цикл `bign-genec` (п. 6.1.3, шаги 1–9) с вычислением порядка группы через `pointCounter` (п. 6.1.2). Возвращает новый неизменяемый `BignCurveParameters` (`Oid` пуст, `Cofactor = 1`).
- `Generate` (вторая перегрузка, детерминированный режим с известным порядком) — выполняет шаги 1–5, 7–9 п. 6.1.3 без вызова внешнего алгоритма подсчёта: в качестве `q` на шаге 6 подставляется `knownOrder` (ровно `n` байт), после чего `q` проходит **все** проверки шага 7 (диапазон, простота, `q ≠ p`, MOV `p^m ≢ 1 (mod q)` для `m = 1..50`). При отбраковке `b` или `q` цикл увеличивает `seed` по модулю `2^64` и повторяется. Предназначена для AC-2 (эталонные `q` из Прил. Б) и сценариев, где порядок группы уже известен из доверенного источника. Это не обход валидации `q`.
- `Validate` — проверка параметров `bign-valec` (п. 6.1.4, шаги 1–6): возвращает `true` («ДА») или `false` («НЕТ») для математически некорректных параметров; при несогласованных длинах буферов выбрасывает `ArgumentException` (см. §4.3, §6).

### 2.5. Сервис ключевых пар `IBignKeyService` (`bign-genkeypair` / `bign-valpubkey`)

Пространство имён `BelTCrypto.Core.Interfaces`; создание — через `BignKeyServiceFactory.Create()` / `Create(BignRandomFillHandler)` в `BelTCrypto.Core.Factories`.

```csharp
public delegate void BignRandomFillHandler(Span<byte> destination);

public interface IBignKeyService
{
    void GenerateKeyPair(BignCurveParameters parameters, Span<byte> d, Span<byte> publicKey);
    void GenerateKeyPair(BignNamedCurve curve, Span<byte> d, Span<byte> publicKey);
    BignKeyPair GenerateKeyPair(BignCurveParameters parameters);
    BignKeyPair GenerateKeyPair(BignNamedCurve curve);

    void ComputePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> d, Span<byte> publicKey);
    void ComputePublicKey(BignNamedCurve curve, ReadOnlySpan<byte> d, Span<byte> publicKey);

    bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> publicKey);
    bool ValidatePublicKey(BignCurveParameters parameters, ReadOnlySpan<byte> xQ, ReadOnlySpan<byte> yQ);
}
```

- **Источник случайности:** `BignKeyServiceFactory.Create()` использует системный CSPRNG (`RandomNumberGenerator.Fill`). Перегрузка `Create(BignRandomFillHandler)` внедряет пользовательский источник (для тестирования отбраковки кандидатов или интеграции с внешним генератором по п. 5.4). Обработчик обязан полностью заполнить `destination` (длина `n` байт) равномерно распределёнными случайными байтами; передача `null` — `KEY-004`.
- **`GenerateKeyPair` (случайный `d`):** вырабатывает `d ∈ {1, …, q − 1}` методом отбраковки (§4.4), записывает `d` (`n` байт) и `publicKey = x_Q ‖ y_Q` (`2n` байт, `Q = d·G`). Перегрузка с `BignNamedCurve` разрешает параметры через `BignCurveParametersFactory.Get`. Перегрузки, возвращающие `BignKeyPair`, выделяют управляемые буферы и передают владение ими вызывающему коду (очистка — через `IDisposable`).
- **`ComputePublicKey` (детерминированный `Q = d·G`):** проверяет длину `d` (`n` байт) и диапазон `1 ≤ d ≤ q − 1`, вычисляет `publicKey = x_Q ‖ y_Q` (`2n` байт). Предназначена для проверки эталонов Прил. Г.1/Г.2 и для TASK-005/006.
- **`ValidatePublicKey`:**
  - Версия с единым буфером `publicKey` ожидает ровно `2n` байт (`x_Q ‖ y_Q`); иная длина — `KEY-002`.
  - Версия с раздельными координатами `xQ`, `yQ` ожидает по `n` байт; иная длина — `ARG-001`.
  - Обе версии реализуют `bign-valpubkey` (п. 6.2.3): возвращают `true` при `0 ≤ x_Q < p`, `0 ≤ y_Q < p` и `y_Q² ≡ x_Q³ + a·x_Q + b (mod p)`; значения координат `≥ p` или точки вне кривой дают `false` (не исключение).

### 2.6. Генератор одноразового личного ключа `IBignNonceGenerator` (`bign-genk`)

Пространство имён `BelTCrypto.Core.Interfaces`; создание — через `BignNonceGeneratorFactory.Create()` в `BelTCrypto.Core.Factories`.

```csharp
public interface IBignNonceGenerator
{
    void Generate(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashOidDer,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default);

    void GenerateWithBeltHash(
        ReadOnlySpan<byte> q,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> hashValue,
        Span<byte> k,
        ReadOnlySpan<byte> additionalData = default);
}
```

- **Уровень стойкости** определяется по длине `q` (`32` → `l = 128`, `n_w = 2`; `48` → `l = 192`, `n_w = 3`; `64` → `l = 256`, `n_w = 4`). Иная длина `q` или `q ≤ 2^(2l−1)` — ошибка `GENK-003`.
- `d` — ровно `n` байт, значение `1 ≤ d ≤ q − 1` (`ARG-001` / `KEY-001`).
- `hashOidDer` — непустая DER-кодированная строка OID функции хэширования `h` (пустой буфер — `GENK-002`). Общий кодек OID (TASK-004) не требуется.
- `hashValue` — значение `H = h(X)`, строго `n` байт (`GENK-001`).
- `additionalData` — необязательная строка `t` произвольной длины (по умолчанию пустая, что эквивалентно отсутствию `t`). Присоединяется как есть, без префикса длины и выравнивания.
- `k` — выходной буфер ровно `n` байт (`ARG-001`), результат `k ∈ {1, …, q − 1}`.
- `GenerateWithBeltHash` — сокращённая перегрузка с встроенной константой DER OID `belt-hash`: `06092A7000020022651F51` (11 байт).

---

## 3. Асинхронные контракты, отмена и прогресс

- Сетевые взаимодействия, очереди сообщений, брокеры и фоновые службы отсутствуют. Все операции выполняются синхронно в вызывающем потоке.
- **`bign-genec` — отмена и прогресс:**
  - Методы `Generate` принимают `CancellationToken cancellationToken = default`. Проверка `cancellationToken.ThrowIfCancellationRequested()` выполняется перед каждой итерацией перебора `seed` и передаётся в `BignPointCountHandler`, чтобы длительный подсчёт порядка группы (Шуф / Шуф—Элкис—Аткин) мог быть прерван кооперативно.
  - При отмене выбрасывается `OperationCanceledException` с переданным токеном; частично сформированные параметры не возвращаются, временные буферы очищаются в `finally`.
  - Необязательный обработчик `BignSeedRejectedHandler` вызывается при отбраковке очередного `seed` (шаг 5 или шаг 7 п. 6.1.3) до его инкремента:
    ```csharp
    public delegate void BignSeedRejectedHandler(ReadOnlySpan<byte> rejectedSeed, int attempt);
    ```
    `rejectedSeed` — 8-байтное little-endian значение отклонённого seed, `attempt` — порядковый номер попытки (начиная с 1). Обработчик не выделяет кучу и не изменяет внутреннее состояние сервиса.
  - Верхний предел числа итераций стандартом не ограничен; единственный штатный способ прерывания — `CancellationToken` или исключение из обработчиков.
- **`bign-genkeypair` и `bign-genk`:** не имеют неограниченных циклов на практике (вероятность отбраковки для стандартных кривых `< 2^-235`, среднее число итераций = 1), `CancellationToken` не требуется.

---

## 4. Криптографические контракты и security-требования

### 4.1. Абстракция подсчёта порядка группы (`BignPointCountHandler`)

Полный алгоритм Шуфа—Элкиса—Аткина (SEA) в TASK-003 **не реализуется** (решение PM). Вместо него определяется именованный делегат (в `BelTCrypto.Core` или `BelTCrypto.Core.Interfaces`):

```csharp
public delegate bool BignPointCountHandler(
    ReadOnlySpan<byte> p,
    ReadOnlySpan<byte> a,
    ReadOnlySpan<byte> b,
    Span<byte> q,
    CancellationToken cancellationToken);
```

- **Вход:** `p`, `a`, `b` — little-endian строки длины `n` байт (`0 < a, b < p`, кривая несингулярна, `b > 0` — квадратичный вычет).
- **Выход:** при возврате `true` обработчик записывает в `q` (`n` байт) канонический порядок группы `|E_{a,b}(F_p)|` в little-endian. При возврате `false` содержимое `q` игнорируется, текущий `seed` отбраковывается (как при неподходящем `q` на шаге 7).
- **Отмена:** при срабатывании `cancellationToken` обработчик выбрасывает `OperationCanceledException` (а не возвращает `false`).
- Передача `null` вместо обработчика — `EC-005`. Тестовый обработчик для AC-4 может возвращать заведомо некорректный `q` (например, составной или `q = p`) на первой итерации и корректный — на второй; для AC-2 используется перегрузка `Generate(..., ReadOnlySpan<byte> knownOrder, ...)` либо лямбда, копирующая эталонный `q` в `q`.

### 4.2. Генерация параметров ЭК `bign-genec` (п. 6.1.3)

**Предварительная валидация (до входа в цикл, BR-3):**
1. `level ∈ {128, 192, 256}` → иначе `EC-001`.
2. `p.Length == n` и `2^(2l−1) < p < 2^(2l)` (старший бит байта `p[n−1]` равен 1), `p` простое (`BignMath.IsProbablePrime`), `p mod 4 == 3` → иначе `EC-002`. Бесконечный перебор `seed` при заведомо непростом `p` недопустим.
3. `a.Length == n` (`ARG-001`), `0 < a < p` → иначе `EC-003`.
4. `seed.Length == 8` → иначе `EC-004`.

**Цикл по текущему `seed` (шаги 1–9 п. 6.1.3):**
1. **Шаг 1:** `t ← ⟨p⟩_{2l} ‖ ⟨a⟩_{2l}` (длина `2n`: 64, 96 или 128 байт).
2. **Шаг 2:** `B ← belt-hash(t ‖ seed) ‖ belt-hash(t ‖ (seed ⊞ ⟨1⟩_{64}))`, где `⊞` — сложение 8-байтных little-endian чисел по модулю `2^64` с переносом (старший байт `seed[7]` — самый значащий). Длина `B` = 64 байта.
3. **Шаг 3:** `b ← B̄ mod p` через `IBignField.Reduce(B, b)` (64-байтный вход допустим для всех `n ∈ {32, 48, 64}`).
4. **Шаги 4–5 (проверка `b`):** условие принятия: `b > 0` **И** `IsQuadraticResidue(b) == true` **И** `(4a³ + 27b²) mod p ≠ 0`.
   - *Обязательное ограничение:* `IBignField.IsQuadraticResidue(0)` возвращает `true`, хотя символ Лежандра `(0/p) = 0`. Поэтому проверка `b > 0` (ненулевое значение) выполняется явно до/вместе с проверкой символа Лежандра.
   - При невыполнении условия: уведомить `onSeedRejected` (если задан), проверить `cancellationToken`, выполнить `seed ← (seed + 1) mod 2^64` (`FF FF FF FF FF FF FF FF` → `00 00 00 00 00 00 00 00`) и перейти к шагу 1.
5. **Шаг 6:** вызвать `pointCounter(p, a, b, q, cancellationToken)` (или подставить `knownOrder`). Если возвращено `false` — перейти к инкременту `seed` (шаг 5).
6. **Шаг 7 (проверка `q`):** одновременно должны выполняться:
   - `2^(2l−1) < q < 2^(2l)`;
   - `q` простое (`BignMath.IsProbablePrime`);
   - `q ≠ p`;
   - `p^m mod q ≠ 1` для всех `m = 1, 2, …, 50` (стойкость к атаке MOV; вычисляется итеративно `v_1 = p mod q`, `v_m = (v_{m−1} · (p mod q)) mod q` с ранним выходом при `v_m == 1`).
   При нарушении любого условия — переход к инкременту `seed` (шаг 5).
7. **Шаг 8:** вычислить `y_G ← b^((p+1)/4) mod p` через `IBignField.Sqrt(b, gy)` (возвращает `true`, так как `b > 0` и `(b/p) = 1`), `x_G ← 0^n`.
8. **Шаг 9:** вернуть `BignCurveParameters` `(level, p, a, b, seed, x_G, y_G, q, Cofactor = 1, Oid = пусто)`.

### 4.3. Проверка параметров ЭК `bign-valec` (п. 6.1.4)

1. **Формат буферов (до вычислений):** длины `p`, `a`, `b`, `q`, `x_G`, `y_G` попарно равны `n ∈ {32, 48, 64}`, `seed.Length == 8`; иначе `ArgumentException` (`ARG-001` / `EC-004`).
2. **Шаги 1–2:** по числовой битовой длине `p` определяется минимальное `l` с условием `p < 2^(2l)`. Если `l ∉ {128, 192, 256}` — вернуть `false`. Проверяются: `2^(2l−1) < p, q < 2^(2l)`; простота `p` и `q`; `p ≡ 3 (mod 4)`; `q ≠ p`; `p^m mod q ≠ 1` для `m = 1..50`. При нарушении — `false`.
3. **Шаги 3–4:** вычисляются `t` и `B` аналогично шагам 1–2 `genec`; `b' ← B̄ mod p`.
4. **Шаг 5:** проверяются все условия:
   - `0 < a < p` и `0 < b < p`;
   - `b ≡ b' (mod p)`;
   - `(4a³ + 27b²) mod p ≠ 0`;
   - `b > 0` и `(b/p) = 1` (`IsQuadraticResidue(b)`);
   - `x_G = 0` и `y_G` побитово равно каноническому корню `b^((p+1)/4) mod p` (противоположный корень `p − y_G` отклоняется);
   - `q·G = O` (`IBignCurve.MultiplyScalar(q, x_G, y_G, false, …, out infinity)` возвращает `infinity == true`).
   При нарушении любого условия (включая сингулярную кривую или некорректную точку `G`) возвращается `false`, необработанные исключения математического ядра наружу не выходят.
5. **Шаг 6:** возвращается `true`.

### 4.4. Генерация пары ключей `bign-genkeypair` (п. 6.2.2) и вычисление `Q = d·G`

- **Равномерный выбор `d` (метод отбраковки, п. 5.4 и BR-7):**
  1. Проверить формат буферов (`d.Length == n`, `publicKey.Length == 2n`) и условие `2^(2l−1) < q < 2^(2l)` (`KEY-003`).
  2. Заполнить буфер `d` (`n` байт) через внедрённый `BignRandomFillHandler`.
  3. Интерпретировать `d` как беззнаковое little-endian целое. Принять кандидат, если `1 ≤ d ≤ q − 1` (т.е. `0 < d < q`). Если `d == 0` или `d ≥ q` — обнулить буфер и повторить выбор.
  4. **Запрещено** использовать приведение по модулю (`random mod q`) или маскирование старших бит без отбраковки, так как это вносит смещение распределения. Для встроенных кривых вероятность отбраковки `< 2^-235`.
- **Вычисление открытого ключа (шаги 2–3 п. 6.2.2):** `Q = (x_Q, y_Q) ← d·G` через `IBignCurve.MultiplyScalar(d, x_G, y_G, false, qx, qy, out infinity)`. Результат записывается как `publicKey = x_Q ‖ y_Q` (`2n` байт). При валидных параметрах и `1 ≤ d ≤ q − 1` точка `Q` конечна (`infinity == false`).
- **Детерминированный режим (`ComputePublicKey`):** валидирует длину `d` (`n` байт, иначе `ARG-001`) и диапазон `1 ≤ d ≤ q − 1` (иначе `KEY-001`), вычисляет `Q = d·G`. Эталонные проверки:
  - `d = 1` → `Q = G = (0, y_G)`;
  - `d = q − 1` → `Q = (0, p − y_G)`;
  - `d`, `Q` из таблицы Г.1 (`bign-curve256v1`) → побитовое совпадение с Прил. Г.1; аналогично `k·G` из Прил. Г.2.
- **Предусловие:** параметры `BignCurveParameters`, переданные в `GenerateKeyPair`/`ComputePublicKey`, должны быть валидными (встроенные кривые проверены при инициализации реестра; пользовательские — через `IBignEcParametersService.Validate`).

### 4.5. Проверка открытого ключа `bign-valpubkey` (п. 6.2.3)

Проверяются **ровно два условия стандарта** (решение PM, BR-9):
1. `0 ≤ x_Q < p` и `0 ≤ y_Q < p` (нулевая координата `x_Q = 0` **допустима**: `G = (0, y_G)` и `(0, p − y_G)` принимаются).
2. `y_Q² ≡ x_Q³ + a·x_Q + b (mod p)` (делегируется `IBignCurve.IsOnCurve(x_Q, y_Q)`).

- Точка `(0, 0)` возвращает `false`, так как `b > 0`.
- Координаты `x_Q = p`, `y_Q = p`, `x_Q = 2^(2l) − 1` возвращают `false` (без исключения).
- Проверка `q·Q = O` в `bign-valpubkey` **не выполняется** (отсутствует в п. 6.2.3). Принадлежность кривой не подтверждает подлинность владельца ключа (п. 5.1, 6.2.3).

### 4.6. Детерминированный одноразовый ключ `bign-genk` (п. 6.3.3) и связь с `belt-wbl`

`bign-genk` вырабатывает **скаляр** `k ∈ {1, …, q − 1}`. Отображение в точку ЭК через `y² = x³ + ax + b`, проверка Лежандра и квадратные корни в данном алгоритме **отсутствуют**.

1. **Валидация входов:**
   - `q.Length ∈ {32, 48, 64}` (отсюда `n` и `n_w = n / 16 ∈ {2, 3, 4}`) и `2^(2l−1) < q < 2^(2l)` → иначе `GENK-003`.
   - `d.Length == n` (`ARG-001`), `1 ≤ d ≤ q − 1` (`KEY-001`).
   - `hashOidDer.Length > 0` (`GENK-002`).
   - `hashValue.Length == n` (`GENK-001`).
   - `k.Length == n` (`ARG-001`).
2. **Инициализация (шаги 1–3 п. 6.3.3):**
   - `θ ← belt-hash(hashOidDer ‖ d ‖ additionalData)` (32 байта; для `belt-hash` `hashOidDer = 06 09 2A 70 00 02 00 22 65 1F 51`).
   - `r ← H` (`n_w` блоков `r_1 ‖ … ‖ r_{n_w}` по 16 байт); счётчик `i ← 1`.
3. **Раунд обновления состояния (шаг 4 п. 6.3.3) для текущего `i`:**
   - `n_w = 2`: `s ← r_1`;
   - `n_w = 3`: `s ← r_1 ⊕ r_2`; `r_1 ← r_2`;
   - `n_w = 4`: `s ← r_1 ⊕ r_2 ⊕ r_3`; `r_1 ← r_2`; `r_2 ← r_3`;
   - `r_{n_w−1} ← belt-block(s, θ) ⊕ r_{n_w} ⊕ ⟨i⟩_{128}`, где `⟨i⟩_{128}` — 16-байтное little-endian представление счётчика (младшие 4 байта — `uint32 LE`, старшие 12 байт — нули);
   - `r_{n_w} ← s`;
   - если `i mod (2 · n_w) == 0` и `r̄ ∈ {1, …, q − 1}` — перейти к завершению; иначе `i ← i + 1` и повторить раунд.
4. **Завершение (шаги 5–6):** `k ← r̄` (ровно `n` байт little-endian); буферы `θ` и `r` очищаются в `finally`.
5. **Связь с `BelTWideBlock` и критичное ограничение по счётчику `i`:**
   - Первые `2n_w` раундов (с `i = 1` по `2n_w`) побитово совпадают с `IBelTWideBlock.Encrypt(r, θ, r)` (`BelTBlockFactory.CreateWide()`).
   - Существующий `BelTWideBlock.Encrypt` всегда начинает нумерацию раундов с `i = 1`. Поэтому при отбраковке кандидата (после `2n_w` раундов) **нельзя** повторно вызывать `Encrypt` с начала: счётчик `i` обязан продолжаться сквозным образом (`2n_w + 1 … 4n_w` и т.д.), а состояние `r` сохраняется между циклами. Реализация `bign-genk` ведёт цикл раундов через `IBelTBlock` (либо использует внутренний шаг с передачей текущего `i`).
6. **Тестовые точки доступа для AC-12 (без расширения публичного API):**
   - Публичный контракт остаётся ограниченным `Generate` / `GenerateWithBeltHash`.
   - Для проверки одиночного раунда, эквивалентности `2n_w` раундов `belt-wbl` и ветки отбраковки кандидата при уменьшенном/тестовом `q` в `internal`-реализации предусматриваются внутренние методы (доступные тестам через `InternalsVisibleTo`, по аналогии с внутренним конструктором `BignField(BigInteger)` из TASK-002):
     - выполнение одного раунда `ExecuteRound(Span<byte> state, ReadOnlySpan<byte> theta, uint i)`;
     - цикл генерации `GenerateCore(...)` без проверки верхней границы `2^(2l−1) < q` (либо внутренняя проверка допустимости кандидата `IsValidCandidate(ReadOnlySpan<byte> candidate, ReadOnlySpan<byte> q)`), позволяющая тесту с малым `q` подтвердить, что проверка диапазона срабатывает только при `i mod 2n_w == 0` и цикл продолжается при `r̄ = 0` или `r̄ ≥ q`.

### 4.7. Гигиена секретов и детерминированность

- **Секреты:** `d`, `k`, `θ`, промежуточное состояние `r` и случайные кандидаты `d` при отбраковке. Публичные данные: параметры кривых, `seed`, `Q`, `OID(h)`, `H`, `t`.
- Все временные буферы с секретами (`stackalloc` или арендованные/временные массивы) очищаются через `CryptographicOperations.ZeroMemory` / `Span.Clear()` в блоках `finally` (включая путь с исключением). Значения секретов не логируются.
- В модели `BignKeyPair` буфер личного ключа очищается при вызове `Dispose()`. При использовании Span-перегрузок время жизни буфера `d` контролирует вызывающий код (рекомендуется `stackalloc` и очистка в `finally`).
- Детерминированный `bign-genk` воспроизводит один и тот же `k` для одинаковых `(q, d, OID(h), H, t)` независимо от платформы и порядка вызовов; изменение любого из входов изменяет результат (BR-13). Повторное использование `k` для разных сообщений при том же `d` исключается за счёт включения `H` в состояние.

---

## 5. Логическая модель данных

### 5.1. `BignCurveParameters` (неизменяемый класс, `BelTCrypto.Core`)

| Атрибут | Тип | Длина / значение | Инвариант |
|---|---|---|---|
| `Level` | `int` | `128` \| `192` \| `256` | Уровень стойкости `l` (бит) |
| `OperandBytes` | `int` | `32` \| `48` \| `64` | `n = Level / 4` (байт) |
| `P` | `ReadOnlySpan<byte>` | `n` байт | Модуль поля `F_p` (LE) |
| `A` | `ReadOnlySpan<byte>` | `n` байт | Коэффициент `a` (LE) |
| `B` | `ReadOnlySpan<byte>` | `n` байт | Коэффициент `b` (LE) |
| `Seed` | `ReadOnlySpan<byte>` | 8 байт | Начальное значение `seed` (LE) |
| `Gx` | `ReadOnlySpan<byte>` | `n` байт | `x_G = 0` для стандартных кривых |
| `Gy` | `ReadOnlySpan<byte>` | `n` байт | Канонический корень `b^((p+1)/4) mod p` |
| `Q` | `ReadOnlySpan<byte>` | `n` байт | Простой порядок группы `q = |E(F_p)|` |
| `Cofactor` | `byte` / `int` | `1` | Кофактор `h` (для встроенных и генерируемых кривых = 1) |
| `Oid` | `ReadOnlySpan<byte>` | 12 байт или пусто | DER OID кривой (для пользовательских — пусто) |

- Конструктор копирует входные массивы (защитное копирование) и проверяет **только структурную согласованность длин** (`Level ∈ {128, 192, 256}` либо вывод `n` из длины `p`; все операнды равны `n` байт; `seed = 8` байт).
- Конструктор **не проверяет** простоту `p`/`q`, дискриминант или уравнение кривой — это позволяет передавать математически некорректные наборы в `bign-valec` (AC-5) и получать `false` вместо исключения конструктора.
- Свойства возвращают `ReadOnlySpan<byte>` поверх приватных массивов — мутация состояния снаружи невозможна. Секретов модель не содержит.

### 5.2. `BignKeyPair` (неизменяемая модель `IDisposable`, `BelTCrypto.Core`)

| Атрибут | Тип | Длина | Назначение |
|---|---|---|---|
| `PrivateKey` | `ReadOnlySpan<byte>` | `n` байт | Личный ключ `d ∈ {1, …, q − 1}` (LE) |
| `PublicKey` | `ReadOnlySpan<byte>` | `2n` байт | Открытый ключ `x_Q ‖ y_Q` (LE) |
| `Qx` / `Qy` | `ReadOnlySpan<byte>` | `n` байт | Проекции координат открытого ключа |

- Владеет внутренними массивами `d` и `Q`; `Dispose()` затирает `PrivateKey` через `CryptographicOperations.ZeroMemory`. Повторный `Dispose()` безопасен.

### 5.3. Семантика результатов валидации

- **Булев результат (`true` / `false`):** математическая проверка `bign-valec` и `bign-valpubkey` для данных корректного формата буферов. `true` = «ДА», `false` = «НЕТ».
- **Исключения `ArgumentException` / `ArgumentNullException`:** ошибки формата буферов, диапазона входов (`l`, `p`, `a`, `seed`, `d`, `H`, пустой `OID(h)`), неизвестная именованная кривая/OID, `null`-ссылки.
- **Исключение `OperationCanceledException`:** отмена длительного перебора `seed` в `bign-genec`.

---

## 6. Обработка ошибок и граничные случаи

Продолжает таблицу кодов TASK-002 (`FIELD-001`, `FIELD-002`, `CURVE-001`, `CURVE-002`, `ARG-001`). Все сообщения — на русском языке, без значений секретов.

| Код | Метод / условие | Тип исключения / результат | Точное сообщение |
|---|---|---|---|
| `EC-001` | `genec`: `l ∉ {128, 192, 256}` | `ArgumentException` | `Уровень стойкости l должен быть равен 128, 192 или 256.` |
| `EC-002` | `genec`: `p` не простое, `p.Length ≠ n`, `p ≤ 2^(2l−1)` или `p ≢ 3 (mod 4)` | `ArgumentException` | `Модуль p должен быть простым числом длиной 2l бит, большим 2^(2l-1) и сравнимым с 3 по модулю 4.` |
| `EC-003` | `genec`: `a = 0` или `a ≥ p` | `ArgumentException` | `Коэффициент a должен удовлетворять условию 0 < a < p.` |
| `EC-004` | `genec` / `BignCurveParameters`: длина `seed ≠ 8` байт | `ArgumentException` | `Параметр seed должен быть 8 байт (64 бит).` |
| `EC-005` | `genec`: `pointCounter == null` | `ArgumentNullException` | `Обработчик вычисления порядка группы (pointCounter) не может быть null.` |
| `EC-006` | `genec` (`knownOrder`): длина `knownOrder ≠ n` | `ArgumentException` | `Операнд должен быть {n} байт (2l бит).` |
| `EC-007` | `genec`: отмена через `CancellationToken` | `OperationCanceledException` | Стандартное сообщение .NET об отмене операции. |
| `CURVE-001` | `BignCurveParametersFactory.Get`: неизвестное значение `BignNamedCurve` | `ArgumentException` | `Неизвестная именованная кривая bign.` |
| `CURVE-002` | `BignCurveParametersFactory.GetByName` / `GetByOid`: кривая не найдена | `ArgumentException` | `Неизвестное имя или идентификатор OID кривой bign.` |
| `KEY-001` | `genkeypair` / `ComputePublicKey` / `genk`: `d = 0` или `d ≥ q` | `ArgumentException` | `Личный ключ d должен быть числом из диапазона [1, q-1].` |
| `KEY-002` | `valpubkey`: `publicKey.Length ≠ 2n` | `ArgumentException` | `Открытый ключ должен состоять из 2n байт (координаты x и y по n байт).` |
| `KEY-003` | `genkeypair` / `ComputePublicKey`: некорректный `q` в параметрах (`q ≤ 2^(2l−1)` или длина `q ≠ n`) | `ArgumentException` | `Порядок q должен удовлетворять условию 2^(2l-1) < q < 2^(2l) (n = 32, 48 или 64 байта).` |
| `KEY-004` | `BignKeyServiceFactory.Create(null)` | `ArgumentNullException` | `Обработчик источника случайности (randomFill) не может быть null.` |
| `GENK-001` | `genk`: `hashValue.Length ≠ n` | `ArgumentException` | `Хэш-значение H должно быть 2l бит (n байт).` |
| `GENK-002` | `genk`: пустой `hashOidDer` | `ArgumentException` | `Идентификатор OID(h) не может быть пустым.` |
| `GENK-003` | `genk`: `q.Length ∉ {32, 48, 64}` или `q ≤ 2^(2l−1)` | `ArgumentException` | `Порядок q должен удовлетворять условию 2^(2l-1) < q < 2^(2l) (n = 32, 48 или 64 байта).` |
| `ARG-001` | Любой метод: длина операнда / координат / выходного буфера ≠ `n` (кроме случаев `KEY-002`, `EC-002`, `EC-004`) | `ArgumentException` | `Операнд должен быть {n} байт (2l бит).` |

**Граничные случаи (обязательные к обработке):**
- `seed = FF FF FF FF FF FF FF FF` при отбраковке переходит в `00 00 00 00 00 00 00 00` (переполнение по модулю `2^64`).
- В `genec` при `b = 0` seed отбраковывается (несмотря на `IsQuadraticResidue(0) == true`); в `valec` при `b = 0` возвращается `false`.
- В `valec` числовая длина `p`, не попадающая в диапазоны 256/384/512 бит при корректной длине буфера (например, `p ≤ 2^255` в 32-байтном буфере), даёт `false`, а не исключение.
- В `valpubkey` координаты `≥ p` дают `false`; изменение `x_Q` или `y_Q` на `±1 (mod p)` для точки Г.1 даёт `false`; `Q = (0, 0)` даёт `false`.
- В `genk` пустая `t` эквивалентна `default`; `t` длиной 23 байта (Г.7) обрабатывается без выравнивания; `H = 0`, `H = q − 1`, `H = q`, `H = 2^(2l) − 1` не вызывают зацикливания и дают `k ∈ [1, q − 1]`.

---

## 7. Матрица трассируемости

| AC | Контракты и правила | Методы / коды ошибок | Метод верификации (NUnit, `BelTCrypto.Tests`) |
|---|---|---|---|
| **AC-1** | §2.2, §2.3, §5.1, BR-1; константы `ba-spec.md` §5.2–5.4 (Прил. Б) | `BignCurveParametersFactory.Get` / `GetByName` / `GetByOid`; `IBignEcParametersService.Validate` | Побитовое сравнение LE-буферов `l, p, a, b, seed, Gx, Gy, q, h, Oid` для всех трёх кривых; `Validate(...) == true` (включая `q·G = O`). |
| **AC-2** | §2.4, §4.2 (шаги 1–9) | `IBignEcParametersService.Generate(l, p, a, seed, knownOrder, …)` | Для каждой кривой Прил. Б передан эталонный `q`; вычисленные `b`, `seed`, `Gx`, `Gy` побитово равны Б.1–Б.3; результат проходит `Validate`. |
| **AC-3** | §4.2 (предварительная валидация), §6 | `EC-001`, `EC-002`, `EC-003`, `EC-004`, `ARG-001` | Негативные тесты: `l = 64/160/320`; составной `p`; `p + 2` (`p ≡ 1 mod 4`); `p` со сброшенным старшим битом; `a = 0`; `a = p`; `seed` длиной 0/4/7/9 байт. Исключение до первого вызова `pointCounter`. |
| **AC-4** | §2.4, §3, §4.1, §4.2 | `BignPointCountHandler`, `BignSeedRejectedHandler`, перегрузка с `knownOrder` | Тестовый `pointCounter`: первая итерация возвращает `b = 0` / неквадратичный вычет / составной `q` / `q = p`, вторая — валидный `q`. Проверка инкремента `seed` (в т.ч. `FF…FF` → `00…00`) и возврата первого валидного набора. |
| **AC-5** | §4.3 (шаги 1–6 п. 6.1.4) | `IBignEcParametersService.Validate(BignCurveParameters)` | Каждый мутант валидной кривой (составной `p`/`q`, `p ≢ 3 mod 4`, `q = p`, `p^m ≡ 1 mod q`, `a = 0`/`≥ p`, `b = 0`/`≥ p`/неверный вывод из `seed`, сингулярная кривая, неквадратичный вычет `b`, `x_G ≠ 0`, `y_G = p − y_G`, `q·G ≠ O`, битовая длина `p` вне диапазона) → `false` без исключений. |
| **AC-6** | §2.5, §4.4 (отбраковка) | `IBignKeyService.GenerateKeyPair`, `BignRandomFillHandler` | Для всех трёх кривых: длины `d = n`, `publicKey = 2n`; `1 ≤ d ≤ q − 1`; `ValidatePublicKey == true`; две пары различны. Тест с подменённым источником случайности: кандидат `0` и `≥ q` отбраковываются. |
| **AC-7** | §2.5, §4.4; Прил. Г.1 и Г.2 | `IBignKeyService.ComputePublicKey`, `KEY-001`, `ARG-001` | Побитовое совпадение `Q = d·G` с Г.1 и `R = k·G` с Г.2; `d = 1` → `G`; `d = q − 1` → `(0, p − y_G)`; `d = 0`, `d = q`, `d = q + 1` → `ArgumentException` с русским сообщением. |
| **AC-8** | §2.5, §4.5 | `IBignKeyService.ValidatePublicKey` | Точки `G = (0, y_G)` на всех трёх кривых, а также `Q` из Г.1 и `R` из Г.2 принимаются (`true`), включая `x_Q = 0`. |
| **AC-9** | §2.5, §4.5, §6 | `ValidatePublicKey`, `KEY-002`, `ARG-001` | Смещение `x` или `y` на `±1`, координаты `(p, y)`, `(x, p)`, `(2^(2l) − 1, y)`, точка `(0, 0)` → `false`; буфер длиной `2n − 1` / `2n + 1` / пустой → `ArgumentException`. |
| **AC-10** | §2.6, §4.6, BR-11; Прил. Г.6 | `IBignNonceGenerator.Generate` / `GenerateWithBeltHash` | Входы из Б.1, Г.1, Г.6 (OID `06092A7000020022651F51`, пустая `t`): `θ = D61E3A91…9BD6C20C`, `k = 829614D8…AE97111E`, `k ∈ [1, q − 1]`. |
| **AC-11** | §2.6, §4.6; Прил. Г.7 (поправка 1) | `IBignNonceGenerator.Generate` | Входы из Г.7 (`t` — 23 байта): `θ = AE443163…4ED33648`, `k = 7ADC8713…A3583107`. |
| **AC-12** | §4.6 (шаг 4, связь с `belt-wbl`, внутренние тестовые точки) | `internal ExecuteRound`, `GenerateCore` / `IsValidCandidate`; сравнение с `IBelTWideBlock.Encrypt` | Для `n_w = 2, 3, 4`: одиночный раунд совпадает с формулами BR-12 (XOR с `⟨i⟩_{128}` LE); `2n_w` раундов с `i = 1` равны `BelTBlockFactory.CreateWide().Encrypt(H, θ, …)`; тест с уменьшенным `q` подтверждает отбраковку `r̄ = 0` / `r̄ ≥ q` и продолжение цикла со сквозным `i` только на кратных `2n_w` итерациях. |
| **AC-13** | §2.6, §4.6, §4.7, §6 | `GENK-001`, `GENK-002`, `GENK-003`, `KEY-001`, `ARG-001` | Ошибки при `d = 0`, `d = q`, `H` длиной ≠ `n`, пустом `OID(h)`; для `l = 128, 192, 256` результат в `[1, q − 1]`; повторный вызов с теми же входами даёт побитово тот же `k`. |
| **AC-14** | §1, §4.7, BR-11 | `BignNonceGeneratorFactory`, `BignKeyServiceFactory`, `CryptographicOperations.ZeroMemory` | `dotnet build BelTCrypto.Net.sln` и `dotnet test` — 0 ошибок, 0 пропусков, все старые и новые тесты зелёные; очистка `d`, `θ`, `r` в `finally` (в т.ч. при исключении); отсутствие логирования секретов и ссылок на кодек TASK-004. |

---

## 8. Решённые неоднозначности и ограничения для архитектора

### Решения PM (зафиксированы как обязательные требования)
1. **Подсчёт порядка `q` в `bign-genec`:** реализация Шуфа—Элкиса—Аткина (п. 6.1.2) **не входит** в TASK-003. Используется внедряемый делегат `BignPointCountHandler` (с `CancellationToken` и опциональным `BignSeedRejectedHandler`) и перегрузка `Generate` с уже известным `knownOrder` для AC-2/AC-4. Возврат `false` из обработчика трактуется как отбраковка текущего `seed`.
2. **`bign-valpubkey`:** строго `0 ≤ x_Q, y_Q < p` (нулевая `x_Q` валидна, `G = (0, y_G)` принимается). Проверка `q·Q = O` в `bign-valpubkey` не выполняется (исправлена опечатка `concept.md`).
3. **`bign-genk`:** вырабатывает скаляр `k ∈ {1, …, q − 1}` без отображения в точку ЭК. Используется встроенный 11-байтный DER OID `belt-hash` (`06092A7000020022651F51`) и произвольный непустой DER OID для других хэшей; зависимости от TASK-004 нет.
4. **Символ Лежандра `(0/p)`:** поскольку `IBignField.IsQuadraticResidue(0)` возвращает `true`, в `genec` и `valec` явно требуется `b > 0`.
5. **Нумерация приложений:** эталонные векторы находятся в **Приложении Г** (Г.1, Г.2, Г.6, Г.7 с «Поправкой к официальной редакции 1»), а не в Приложении Д (модуль АСН.1).
6. **Модель `BignCurveParameters`:** конструктор проверяет только длины буферов, чтобы `bign-valec` мог возвращать `false` на математически некорректных параметрах без аварийного завершения.
7. **Сквозной счётчик `i` в `bign-genk`:** повторный цикл после отбраковки кандидата продолжает нумерацию раундов (`2n_w + 1 … 4n_w`), а не сбрасывает её на 1, как делает `BelTWideBlock.Encrypt`.

### Выбор, оставленный архитектору (в рамках данных контрактов)
- Точное распределение новых типов по файлам внутри `BelTCrypto.Core` (при соблюдении пространств имён `BelTCrypto.Core`, `.Interfaces`, `.Factories` и конвенции «один публичный класс = один файл»).
- Кэширование уже построенных `IBignField`/`IBignCurve` внутри записей реестра встроенных кривых (для исключения повторного теста Миллера—Рабина на горячем пути) — при условии, что публичная модель `BignCurveParameters` остаётся неизменяемой и конструктор не валидирует математику.
- Внутреннее представление `BignKeyPair` (класс с защитным копированием массивов и `IDisposable`) и конкретная сигнатура `internal`-метода одиночного раунда `genk` для тестов AC-12.
- Использование `uint` (как в `BelTWideBlock`) или `ulong` для счётчика раундов `i` в `bign-genk` (при `i < 2^32` их LE-представления в 16-байтном блоке идентичны).
- Наследуемое из TASK-002 ограничение: внутренняя арифметика на `System.Numerics.BigInteger` не является постоянновременной и использует кучу; замена на фиксированную арифметику/Montgomery — отдельная задача техдолга, не блокирующая TASK-003.
