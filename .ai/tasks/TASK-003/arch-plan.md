# TASK-003 — arch-plan.md — Параметры кривых и управление ключами bign (раздел 6 СТБ 34.101.45-2013)

**Входные документы:** `.ai/tasks/TASK-003/sa-contracts.md`, `.ai/tasks/TASK-003/ba-spec.md`, `.ai/tasks/TASK-002/arch-plan.md`, `.ai/tasks/TASK-002/summary.md`.
**Базовое состояние репозитория:** `master` (коммит `5689875`), .NET SDK `10.0.405`, `dotnet build BelTCrypto.Net.sln` — 0 ошибок, `dotnet test` — 81/81 PASS. Существующее предупреждение CS0067 в `BelTCrypto.Net/Services/BelTEcbCryptoService.cs` к задаче не относится и не исправляется.

---

## 1. Архитектура и границы компонентов (.NET)

**Затрагиваемые проекты:** только `BelTCrypto.Core` (+ NUnit-тесты в `BelTCrypto.Tests`). Проект `BelTCrypto.Net` не изменяется. Новых проектов, внешних NuGet-пакетов и ссылок на кодек OID (TASK-004) нет — только BCL.

**Настройки проекта и видимость:**
- `BelTCrypto.Core/BelTCrypto.Core.csproj` — SDK-стиль (`Microsoft.NET.Sdk`, `net10.0`, `ImplicitUsings=enable`, `Nullable=enable`). Элементы `<Compile>` не заданы: все новые `*.cs` подхватываются глобом автоматически. **Файл `.csproj` не изменяется.**
- `[assembly: InternalsVisibleTo("BelTCrypto.Tests")]` уже объявлен в `BelTCrypto.Core/BlockUtils.cs:5`. Дублировать атрибут или переносить его в `.csproj` не требуется — внутренние методы сервисов доступны тестам сразу.

**Слоистая диаграмма и направление зависимостей (SOLID):**
```
┌──────────────────────── BelTCrypto.Core.Factories (public static) ─────────────────────────┐
│ BignCurveParametersFactory  BignEcParametersServiceFactory  BignKeyServiceFactory         │
│                                                    BignNonceGeneratorFactory              │
└───────┬──────────────────────────────┬───────────────────────────┬─────────────────────────┘
        │ Get / GetByName / GetByOid   │ Create()                  │ Create([randomFill])
        ▼                              ▼                           ▼
┌─── BelTCrypto.Core (модели и internal-реализации) ─────────────────────────────────────────┐
│ BignNamedCurve, BignCurveParameters (immutable), BignKeyPair (IDisposable)                 │
│ BignValidation (internal: тексты ошибок §6, LE-сравнение, seed+1 mod 2^64)                │
│ BignCurveRegistry (internal: hex-константы Прил. Б + Lazy<BignCurveContext>)              │
│ BignCurveContext  (internal: Parameters + IBignField + IBignCurve + Order; CWT-кэш)       │
│ BignEcParametersService ──► BignNonceGenerator ──► BignKeyService (randomFill + CSPRNG)   │
└───────┬──────────────────────────────┬───────────────────────────┬─────────────────────────┘
        │ используют IBignField / IBignCurve / BignMath (TASK-002, без изменений)
        │ IBelTHash / BelTHashFactory.Create()      │ IBelTBlock / BelTBlockFactory.Create()
        ▼                                           ▼ (и IBelTWideBlock только в тестах AC-12)
   belt-hash (stackalloc, без кучи)          belt-block (stackalloc, без кучи)
```
- Публичный API — только `ReadOnlySpan<byte>` / `Span<byte>` в little-endian и именованные делегаты (`BignPointCountHandler`, `BignSeedRejectedHandler`, `BignRandomFillHandler`). `System.Numerics.BigInteger` остаётся строго внутри `BelTCrypto.Core`.
- Все сервисы — `internal sealed`, не хранят изменяемого состояния между вызовами, создаются через статические `*Factory.Create(...)`. DI-контейнера в ядре нет.
- Делегаты с `Span<byte>` / `ReadOnlySpan<byte>` размещаются в `BelTCrypto.Core.Interfaces` (нельзя использовать `Func<...>`/`Action<...>` из-за ограничения C# на ref-структуры в обобщённых типах).
- **Ядро TASK-002 (`BignMath.cs`, `BignField.cs`, `BignCurve.cs`, `BignPoint.cs`, `IBignField`, `IBignCurve`) не изменяется.**

---

## 2. Хранилище данных и миграции EF Core

Не применимо. Вычислительный модуль без персистентного состояния, БД и миграций.

---

## 3. Highload, конкурентность, кэширование и отмена

### 3.1. Представление констант и кэширование контекстов
- **Константы встроенных кривых:** хранятся в `BignCurveRegistry` в виде `private const string` hex-литералов (без пробелов, little-endian, как в `ba-spec.md` §5.2–5.4), OID — `static ReadOnlySpan<byte>` поверх литералов (`Convert.FromHexString` / посимвольный разбор один раз при инициализации). Разбор hex-строки — только при создании записи реестра, не на каждый вызов.
- **Ленивая потокобезопасная инициализация:** для каждой из трёх кривых в `BignCurveRegistry` создаётся `private static readonly Lazy<BignCurveContext>` (режим `ExecutionAndPublication` по умолчанию гарантирует однократную инициализацию под блокировкой CLR и видимость записанных полей всем потокам).
- **Контекст `BignCurveContext` (internal):** содержит `BignCurveParameters Parameters`, `IBignField Field`, `IBignCurve Curve` и распарсенный `BigInteger Order`. Создание `BignField` один раз выполняет Миллер—Рабин; `BignCurve` проверяет дискриминант.
- **Кэш для пользовательских параметров:** статический `ConditionalWeakTable<BignCurveParameters, BignCurveContext>` внутри `BignCurveContext` (`GetValue(parameters, static p => CreateCore(p))`). Повторные `Validate`, `ComputePublicKey`, `GenerateKeyPair`, `ValidatePublicKey` для одного и того же экземпляра `BignCurveParameters` (встроенного или пользовательского) используют готовый `IBignField`/`IBignCurve` без повторного Миллера—Рабина. `ConditionalWeakTable` не удерживает пользовательские параметры в памяти после их сборки GC и потокобезопасен. Если `CreateCore` выбросил `ArgumentException` (некорректная математика), исключение не кэшируется.
- **Иммутабельность:** `BignCurveParameters` копирует входные буферы в приватные `byte[]`, свойства возвращают `ReadOnlySpan<byte>` — внешняя мутация невозможна. Конкурентные вызовы `IBignField`/`IBignCurve`/`IBelTHash`/`IBelTBlock` используют только локальные переменные и `stackalloc`, поэтому сервисы полностью потокобезопасны.

### 3.2. Отмена и прогресс `bign-genec`
- Перед каждой итерацией перебора `seed` вызывается `cancellationToken.ThrowIfCancellationRequested()`.
- `BignPointCountHandler` получает тот же `CancellationToken` и обязан бросить `OperationCanceledException` при отмене (а не вернуть `false`).
- `BignSeedRejectedHandler` вызывается при отбраковке `b` или `q` до инкремента `seed` (`attempt` начинается с 1, `rejectedSeed` — 8-байтный LE-срез текущего `stackalloc`-буфера).
- При `OperationCanceledException` выходные буферы не заполняются частичными результатами; временные буферы очищаются в `finally`.

---

## 4. Криптография, гигиена секретов и алгоритмические решения

### 4.1. Аудит выделения памяти в переиспользуемых примитивах
- **`BeltHash` (`BelTHash.cs`):** кучу не выделяет — все буферы `r`, `s`, `t`, `h`, `compressInput` (64 Б), `finalInput` (64 Б) выделены через `stackalloc`, секретные состояния затираются `CryptographicOperations.ZeroMemory` в `finally`. Ограничение: `IBelTHash` не имеет потокового API, поэтому вход для `belt-hash` нужно собирать в непрерывный буфер.
- **`BelTBlock` (`BelTBlock.cs`):** кучу не выделяет — `stackalloc uint[8]` для раундовых ключей затирается в `finally`. Подходит для вызова внутри каждого раунда `bign-genk`.
- **`BelTWideBlock` (`BelTWideBlock.cs`):** кучу не выделяет, но метод `Encrypt` всегда начинает цикл с `i = 1`, а `ExecuteEncryptStep` приватен. Повторный вызов `Encrypt` после отбраковки кандидата искажает счётчик раундов. Поэтому `BignNonceGenerator` реализует собственный шаг раунда через `IBelTBlock`.
- **`BignField` / `BignCurve` / `BignMath`:** внутренне аллоцируют `BigInteger` в куче и не являются постоянновременными (зафиксированный техдолг TASK-002). В слое TASK-003 мы дополнительно избегаем `BigInteger` там, где достаточно побайтовых операций над LE-буферами: проверка верхнего бита `2^(2l−1) < v < 2^(2l)` (`(v[n-1] & 0x80) != 0`), `q == p` (`SequenceEqual`), сравнение кандидата `0 < r̄ < q` в `bign-genk` (сравнение байтов от старшего к младшему).

### 4.2. Правила выделения и очистки буферов
- **`BignNonceGenerator`:**
  - `θ` (32 Б), состояние `r` (`n` Б), рабочие блоки `s`, `beltOut`, `iBlock` (по 16 Б) — `stackalloc` в публичном методе `Generate` / `GenerateCore`, затираются `CryptographicOperations.ZeroMemory` в `finally`.
  - Конкатенация `t_input = p ‖ a ‖ seed` / `t_input = p ‖ a ‖ (seed+1)` в `genec`/`valec` (длина `2n + 8 ≤ 136` Б) — `stackalloc byte[2*n + 8]` + `ZeroMemory` в `finally`.
  - Конкатенация `OID(h) ‖ d ‖ t` для вычисления `θ`: если `oid.Length + n + additionalData.Length ≤ 512` — `stackalloc`, иначе аренда `ArrayPool<byte>.Shared.Rent(totalLength)`. В `finally` обязательно `CryptographicOperations.ZeroMemory(buffer)` по всей длине арендованного массива перед `ArrayPool.Return`. Это защищает от переполнения стека при большом `t` и не оставляет `d` в куче.
- **`BignKeyService`:**
  - Span-перегрузки пишут `d` прямо в буфер вызывающего (рекомендация в XML-doc: `stackalloc` + очистка вызывающим кодом). Временные буферы `qx`, `qy` для `MultiplyScalar` — `stackalloc`.
  - Перегрузки, возвращающие `BignKeyPair`: приватный ключ выделяется через `GC.AllocateArray<byte>(n, pinned: true)` (по аналогии с `SecureCryptoKey` — исключает перемещение секрета GC по куче), открытый ключ — `new byte[2 * n]`. `BignKeyPair.Dispose()` затирает `_privateKey` через `CryptographicOperations.ZeroMemory`, идемпотентен; свойства после `Dispose()` бросают `ObjectDisposedException`.
- **`bign-genec`:** буферы `b`, `q`, `B`, `y_G` — `stackalloc` (`≤ 64` Б каждый), очистка в `finally`. Параметры кривой и `seed` публичны, но временные буферы всё равно затираются единообразно.
- Логирования в `BelTCrypto.Core` нет; значения `d`, `k`, `θ`, `r` не включаются в сообщения исключений.

### 4.3. Алгоритмические инварианты, обязательные для Developer
1. **`bign-genec` (п. 6.1.3):**
   - До входа в цикл: `level ∈ {128,192,256}` (`EC-001`); `p.Length == n`, старший бит `p[n-1]` установлен, `BignMath.IsProbablePrime(p)`, `p % 4 == 3` (`EC-002`); `a.Length == n` (`ARG-001`), `0 < a < p` (`EC-003`); `seed.Length == 8` (`EC-004`); `pointCounter != null` (`EC-005`); для перегрузки с `knownOrder` — `knownOrder.Length == n` (`EC-006`).
   - Шаг 2: `B = belt-hash(t ‖ seed) ‖ belt-hash(t ‖ (seed+1 mod 2^64))` — два вызова `ComputeHash` в срезы 64-байтного буфера `B`.
   - Шаг 3: `b = B mod p` через `IBignField.Reduce(B, b)` (вход 64 Б допустим для всех `n ∈ {32,48,64}`).
   - Шаги 4–5: принятие только при `b > 0` **и** `field.IsQuadraticResidue(b)` **и** ненулевом дискриминанте `4a³ + 27b² mod p` (проверяется через `BignCurveFactory.Create` в `try/catch` или через `field.Mul`/`Add`; `IsQuadraticResidue(0)` возвращает `true`, поэтому проверка `b > 0` обязательна).
   - Шаг 7: `q` принимается, если старший бит `q[n-1]` установлен, `q` простое, `q != p` и `p^m mod q != 1` для `m = 1..50` (итеративно `v = (v * (p mod q)) % q` с ранним выходом при `v == 1`). В перегрузке с `knownOrder` невалидный `knownOrder` отбраковывается на каждой итерации — цикл продолжается до `CancellationToken`.
   - Шаг 8: `Gx = 0`, `Gy = field.Sqrt(b, gy)` (канонический корень `b^((p+1)/4) mod p`). Возвращаемый `BignCurveParameters` имеет `Cofactor = 1` и пустой `Oid`.
2. **`bign-valec` (п. 6.1.4):**
   - Сначала проверка длин буферов (`n ∈ {32,48,64}`, `seed.Length == 8`) — при нарушении `ArgumentException` (`ARG-001` / `EC-004`). Далее любые математические несоответствия дают `false`, а не исключение.
   - Проверка битовой длины `p` по буферу, простоты `p`/`q`, `p mod 4 == 3`, `q != p`, MOV `m = 1..50`, вычисление `b'` из `seed` и сравнение `b == b'`.
   - Построение `BignField`/`BignCurve` через `BignCurveContext.TryGet` оборачивается в `try/catch (ArgumentException)` → `return false` (сингулярная кривая и непростой модуль — штатный `false`).
   - Проверка `0 < a, b < p`, `b > 0` + `IsQuadraticResidue(b)`, `x_G == 0`, побитовое равенство `y_G == Sqrt(b)`, `q·G = O` через `MultiplyScalar(..., out infinity)` (`infinity == true`).
3. **`bign-genkeypair` / `ComputePublicKey`:**
   - Проверка `2^(2l−1) < q < 2^(2l)` (`KEY-003`), длины `d` (`ARG-001`) и диапазона `1 ≤ d ≤ q − 1` (`KEY-001`) — сравнением LE-буферов без `BigInteger`.
   - Случайный `d` — только методом отбраковки (`0 < d < q`), никакого `% q` или обрезания битов. Отклонённый кандидат затирается перед повторным заполнением.
4. **`bign-valpubkey` (п. 6.2.3):** ровно `0 ≤ x_Q, y_Q < p` и уравнение кривой через `IBignCurve.IsOnCurve`. Нулевая `x_Q` валидна. Проверка `q·Q = O` не выполняется. Длина единого буфера ≠ `2n` — `KEY-002`; раздельных координат ≠ `n` — `ARG-001`.
5. **`bign-genk` (п. 6.3.3) и сквозной счётчик `i`:**
   - Валидация `q.Length ∈ {32,48,64}` и старшего бита `q` (`GENK-003`), `d` (`ARG-001` / `KEY-001`), `hashOidDer.Length > 0` (`GENK-002`), `hashValue.Length == n` (`GENK-001`), `k.Length == n` (`ARG-001`). Простота `q` в `genk` не проверяется.
   - Счётчик раундов `uint i = 1` (как в `BelTWideBlock`; младшие 4 байта в `⟨i⟩_{128}` LE, старшие 12 байт — нули). Проверка кандидата `IsValidCandidate` — **только** при `i % (2 * n_w) == 0`. При отбраковке `i` продолжает увеличиваться (`unchecked(i + 1)`), состояние `r` между циклами сохраняется.
   - Конструктор `BignNonceGenerator` создаёт `IBelTHash` и `IBelTBlock` через фабрики; DER OID `belt-hash` (`06092A7000020022651F51`) — внутренняя константа класса.

---

## 5. Потоки реализации (с изоляцией файлов)

### 5.1. Полный перечень новых файлов

| Файл | Тип | Ответственность | Workstream |
|---|---|---|---|
| `BelTCrypto.Core/BignNamedCurve.cs` | `public enum` | `Curve256V1=1`, `Curve384V1=2`, `Curve512V1=3` | **A** |
| `BelTCrypto.Core/BignCurveParameters.cs` | `public sealed class` | Неизменяемые параметры ЭК; защитное копирование; проверка **только длин** (`Level ∈ {128,192,256}` или вывод из `p.Length`, операнды `n` Б, `seed` 8 Б, `cofactor ≥ 1`, `oid` 0 или 12 Б); свойства `ReadOnlySpan<byte>` | **A** |
| `BelTCrypto.Core/BignKeyPair.cs` | `public sealed class : IDisposable` | Pinned-массив `d` и массив `Q`; проекции `Qx`/`Qy`; идемпотентный `Dispose` с `ZeroMemory`; `ObjectDisposedException` после очистки | **A** |
| `BelTCrypto.Core/BignValidation.cs` | `internal static class` | Точные русскоязычные тексты ошибок `sa-contracts` §6, `GetOperandBytes(level)`, проверка длин, `HasTopBit`, `CompareLittleEndian`, `AddOneLe64` (перенос по модулю `2^64`) | **A** |
| `BelTCrypto.Core/BignCurveContext.cs` | `internal sealed class` | Иммутабельный контекст `(Parameters, Field, Curve, Order)` + `ConditionalWeakTable`-кэш (`TryGet(parameters, out context)`) | **A** |
| `BelTCrypto.Core/BignCurveRegistry.cs` | `internal static class` | Hex-константы Прил. Б.1–Б.3, DER OID, `Lazy<BignCurveContext>` для 3 кривых; поиск по enum / имени (без учёта регистра) / OID; самопроверка целостности | **A** (самопроверка `bign-valec` подключается в интеграционном шаге) |
| `BelTCrypto.Core/Factories/BignCurveParametersFactory.cs` | `public static class` | `Get`, `GetByName`, `GetByOid`, `TryGetByName`, `TryGetByOid` (коды `CURVE-001`/`CURVE-002`) | **A** |
| `BelTCrypto.Tests/BignCurveParametersTests.cs` | NUnit `[TestFixture]` | AC-1 (константы, неизменяемость, поиск по имени/OID, ошибки) | **A** |
| `BelTCrypto.Core/Interfaces/BignPointCountHandler.cs` | `public delegate` | Сигнатура подсчёта порядка `q` с `CancellationToken` | **B** |
| `BelTCrypto.Core/Interfaces/BignSeedRejectedHandler.cs` | `public delegate` | Уведомление об отбраковке `seed` и номере попытки | **B** |
| `BelTCrypto.Core/Interfaces/IBignEcParametersService.cs` | `public interface` | `Generate` (2 перегрузки), `Validate` | **B** |
| `BelTCrypto.Core/BignEcParametersService.cs` | `internal sealed class` | `bign-genec` (п. 6.1.3, обе перегрузки) и `bign-valec` (п. 6.1.4) | **B** |
| `BelTCrypto.Core/Factories/BignEcParametersServiceFactory.cs` | `public static class` | `Create() -> IBignEcParametersService` | **B** |
| `BelTCrypto.Tests/BignEcParametersServiceTests.cs` | NUnit `[TestFixture]` | AC-1 (самопроверка `Validate` встроенных кривых), AC-2, AC-3, AC-4, AC-5 | **B** |
| `BelTCrypto.Core/Interfaces/BignRandomFillHandler.cs` | `public delegate` | `void (Span<byte> destination)` | **C** |
| `BelTCrypto.Core/Interfaces/IBignKeyService.cs` | `public interface` | `GenerateKeyPair` (4 перегрузки), `ComputePublicKey` (2), `ValidatePublicKey` (2) | **C** |
| `BelTCrypto.Core/BignKeyService.cs` | `internal sealed class` | Отбраковка случайного `d`, `Q = d·G`, `bign-valpubkey` | **C** |
| `BelTCrypto.Core/Factories/BignKeyServiceFactory.cs` | `public static class` | `Create()` (CSPRNG) и `Create(BignRandomFillHandler)` (`KEY-004` при `null`) | **C** |
| `BelTCrypto.Tests/BignKeyServiceTests.cs` | NUnit `[TestFixture]` | AC-6, AC-7 (Г.1/Г.2), AC-8, AC-9, тесты `BignKeyPair.Dispose` | **C** |
| `BelTCrypto.Core/Interfaces/IBignNonceGenerator.cs` | `public interface` | `Generate`, `GenerateWithBeltHash` | **D** |
| `BelTCrypto.Core/BignNonceGenerator.cs` | `internal sealed class` | `bign-genk` (п. 6.3.3) + internal-точки `ExecuteRound`, `GenerateCore`, `IsValidCandidate`, `ComputeTheta` | **D** |
| `BelTCrypto.Core/Factories/BignNonceGeneratorFactory.cs` | `public static class` | `Create() -> IBignNonceGenerator` | **D** |
| `BelTCrypto.Tests/BignNonceGeneratorTests.cs` | NUnit `[TestFixture]` | AC-10 (Г.6), AC-11 (Г.7), AC-12, AC-13, AC-14 (детерминированность/производительность) | **D** |

**Существующие файлы, которые НЕ изменяются ни в одном потоке:** `BignMath.cs`, `BignField.cs`, `BignCurve.cs`, `BignPoint.cs`, `BlockUtils.cs`, `BeltHash.cs`, `BelTBlock.cs`, `BelTWideBlock.cs`, `BignReferenceVectorsTests.cs`, `BignHex.cs`, `BelTCrypto.Core.csproj`, `BelTCrypto.Tests.csproj`. Общих изменяемых файлов у потоков B, C, D нет. Если в `BignReferenceVectorsTests.cs` останутся комментарии «Прил. Д», в рамках TASK-003 они не правятся; в новых тестах используется корректная нумерация «Прил. Г.1 / Г.2 / Г.6 / Г.7».

### 5.2. Стратегия выполнения: последовательная или параллельная

**Рекомендация:** при работе одного агента Developer — **строго последовательно A → B → C → D** (кодовая база компактная, ~23 небольших файла, отсутствие накладных расходов на слияние). При использовании параллельных субагентов — **двухфазная схема**:
- **Фаза 1 (последовательно, один разработчик):** Workstream A создаёт модели, `BignValidation`, `BignCurveContext` и `BignCurveParametersFactory`/`BignCurveRegistry` и сдаёт `BignCurveParametersTests`. Без этой базы B и C не скомпилируются.
- **Фаза 2 (параллельно в отдельных worktree после слияния A):** B (`genec`/`valec`), C (`genkeypair`/`valpubkey`) и D (`genk`) работают по непересекающимся наборам файлов из таблицы §5.1. Каждый поток запускает `dotnet test --filter` по своему тестовому классу.
- **Фаза 3 (интеграция, последовательно):** в `BignCurveRegistry` при статической инициализации добавляется однократная самопроверка встроенных наборов через `BignEcParametersService.Validate` (`sa-contracts` §2.3; исключение при инициализации означает повреждение констант сборки), прогоняется полный набор тестов.

**Контракт внутренних тестовых точек Workstream D (фиксируется для QA):**
```csharp
internal void ExecuteRound(Span<byte> state, ReadOnlySpan<byte> theta, uint i);
internal void GenerateCore(
    ReadOnlySpan<byte> q, ReadOnlySpan<byte> d, ReadOnlySpan<byte> hashOidDer,
    ReadOnlySpan<byte> hashValue, Span<byte> k,
    ReadOnlySpan<byte> additionalData = default,
    bool enforceOrderRange = true);
internal static bool IsValidCandidate(ReadOnlySpan<byte> candidate, ReadOnlySpan<byte> q);
internal static void ComputeTheta(
    ReadOnlySpan<byte> d, ReadOnlySpan<byte> hashOidDer,
    ReadOnlySpan<byte> additionalData, Span<byte> theta);
```
Публичные `Generate`/`GenerateWithBeltHash` вызывают `GenerateCore(..., enforceOrderRange: true)`. Тест AC-12 вызывает `GenerateCore(..., enforceOrderRange: false)` с уменьшенным тестовым `q`, чтобы искусственно увеличить вероятность `r̄ = 0` или `r̄ ≥ q`, и проверяет, что выход из цикла происходит только на `i`, кратном `2·n_w`.

**Конвенции кода:**
- XML-doc и сообщения исключений — на русском языке, со ссылками на пункты СТБ 34.101.45-2013 (п. 6.1.3, 6.1.4, 6.2.2, 6.2.3, 6.3.3, Прил. Б, Прил. Г).
- Тексты исключений строго из таблицы `sa-contracts.md` §6; коды ошибок указываются в `[Description]` тестов.
- Временные секретные буферы — `stackalloc` / `ArrayPool` с `CryptographicOperations.ZeroMemory` в `finally`. В `catch` не проглатывать `OperationCanceledException`.

---

## 6. План верификации и отката

### 6.1. Команды сборки и тестирования
В окружении архитектора установлен .NET SDK `10.0.405` (команды проверены на базовом коммите — 81/81 PASS):
```bash
dotnet build BelTCrypto.Net.sln --nologo
dotnet test BelTCrypto.Net.sln --no-build --nologo
# Точечный прогон по мере реализации потоков:
dotnet test BelTCrypto.Tests/BelTCrypto.Tests.csproj --filter "FullyQualifiedName~BignCurveParametersTests|FullyQualifiedName~BignEcParametersServiceTests|FullyQualifiedName~BignKeyServiceTests|FullyQualifiedName~BignNonceGeneratorTests"
```

### 6.2. Покрытие критериев приёмки (AC-1..AC-14)
| Тестовый файл | AC | Ключевые сценарии |
|---|---|---|
| `BignCurveParametersTests.cs` | AC-1 | Побитовое сравнение `p, a, b, seed, Gx, Gy, q, h=1, Oid` для Б.1–Б.3; `GetByName` (регистр), `GetByOid`, `TryGet*`; неизменяемость (изменение исходного массива не меняет модель); `CURVE-001`, `CURVE-002` |
| `BignEcParametersServiceTests.cs` | AC-1, AC-2, AC-3, AC-4, AC-5 | `Validate` всех 3 встроенных кривых; `Generate` с `knownOrder` для Б.1–Б.3; негативные входы `genec` до вызова `pointCounter` (`l=64/160/320`, составной `p`, `p+2`, сброшенный старший бит `p`, `a=0`, `a=p`, длины `seed` 0/4/7/9, `pointCounter=null`, `knownOrder.Length≠n`); отбраковка `seed` (`b=0`, невычет, сингулярность, составной `q`, `q=p`, `FF…FF→00…00`, отмена `OperationCanceledException`); мутанты `Validate` (каждый пункт AC-5, включая MOV `m≤50`, `y_G = p−y_G`, `x_G≠0`, `q·G≠O`, битовая длина `p` вне диапазона, сингулярность — без исключений) |
| `BignKeyServiceTests.cs` | AC-6, AC-7, AC-8, AC-9 | Генерация пар для 3 кривых (`1≤d<q`, `ValidatePublicKey==true`, пары различны); подменённый `BignRandomFillHandler` (кандидаты `0` и `q` отбраковываются, `KEY-004`); эталоны Г.1 и Г.2 через `ComputePublicKey`; `d=1→G`, `d=q−1→(0, p−y_G)`, `d=0/q/q+1→ArgumentException`; `ValidatePublicKey` для `G` (3 кривые), `Q`, `R`; смещения координат `±1`, `x=p`, `y=p`, `2^(2l)−1`, `(0,0)` → `false`; неверные длины буферов (`KEY-002`/`ARG-001`); очистка `d` при `BignKeyPair.Dispose()` |
| `BignNonceGeneratorTests.cs` | AC-10, AC-11, AC-12, AC-13, AC-14 | Эталоны Г.6 (`θ`, `k` при пустой `t`) и Г.7 (`θ`, `k` при `t` 23 Б, поправка 1); одиночный `ExecuteRound` против формул BR-12 для `n_w=2,3,4`; `2n_w` раундов == `BelTBlockFactory.CreateWide().Encrypt`; отбраковка кандидата со сквозным `i` на малых `q` через `GenerateCore`; ошибки `GENK-001/002/003`, `KEY-001`, `ARG-001`; граничные `H = 0, q−1, q, 2^(2l)−1`; детерминированность для `l=128,192,256`; порог `< 50 мс` на `curve256v1`; контроль отсутствия ссылок на TASK-004 |

### 6.3. Типовые ошибки (pitfalls) для QA и Developer
1. Пропуск исключения `BignCurveFactory.Create` («Кривая сингулярна…») или `BignFieldFactory.Create` («Модуль p…») наружу из `Validate` — в `Validate` это всегда `false`.
2. Проверка `IsQuadraticResidue(b)` без `b > 0` — для `b = 0` ядро возвращает `true`.
3. Использование `BelTWideBlock.Encrypt` внутри цикла `bign-genk` — сбрасывает счётчик `i` на 1 после отбраковки кандидата.
4. Сборка входа `belt-hash` в обычный `byte[]` в куче без очистки или `stackalloc` без верхнего лимита длины `t` (риск `StackOverflowException`) — применять порог 512 Б и `ArrayPool`.
5. Проверка простоты `q` в `bign-genk` — не требуется стандартом и замедляет вызов; кроме того, тест AC-12 использует несобственные тестовые `q`.
6. Трактовка нулевой `x_Q` в `bign-valpubkey` как ошибки — `G = (0, y_G)` обязана приниматься.

### 6.4. Откат
Все изменения аддитивны: ни один существующий `.cs` или `.csproj` файл не правится. Откат выполняется удалением 19 новых файлов в `BelTCrypto.Core` и 4 новых тестовых файлов в `BelTCrypto.Tests` (либо `git revert` коммита задачи). Существующие 81 тест и сборка `BelTCrypto.Net` после отката остаются в исходном зелёном состоянии.
