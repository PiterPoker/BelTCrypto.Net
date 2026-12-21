# TASK-003 — dev-report.md (сводный отчёт: Workstreams A–D, Фаза 3 — интеграция и верификация)

**Дата:** 2026-12-19 (Фаза 1, Workstream A); 2026-12-20 (Фазы 2–3, Workstreams B, C, D и интеграция)
**Статус:** все потоки A–D интегрированы; `dotnet build` — 0 ошибок, `dotnet test` — **176/176** пройдено (0 пропусков).

## Сводка изменений

Реализован базовый слой `BelTCrypto.Core` для СТБ 34.101.45-2013 (Приложение Б):
- Перечисление `BignNamedCurve` (`Curve256V1 = 1`, `Curve384V1 = 2`, `Curve512V1 = 3`).
- Неизменяемая модель `BignCurveParameters` с защитным копированием буферов и проверкой **только структурных длин** (`l ∈ {128, 192, 256}`, операнды `n = l / 4` байт, `seed = 8` байт, `h ≥ 1`, `oid` 0 или 12 байт). Математическая валидация параметров выполняется через `bign-valec` (Workstream B).
- Модель `BignKeyPair : IDisposable`: личный ключ `d` копируется в pinned-массив (`GC.AllocateArray<byte>(n, pinned: true)`), открытый ключ `x_Q ‖ y_Q` — в `byte[2n]`. Метод `Dispose()` идемпотентен и затирает `d` через `CryptographicOperations.ZeroMemory`; обращение к свойствам после очистки выбрасывает `ObjectDisposedException`.
- Внутренний класс `BignValidation`: точные русскоязычные сообщения ошибок `sa-contracts.md` §6 (`EC-001..006`, `CURVE-001/002`, `KEY-001..004`, `GENK-001..003`, `ARG-001`) и побайтовые LE-хелперы без выделения памяти.
- Внутренний класс `BignCurveContext` с `ConditionalWeakTable`-кэшем построенных `IBignField`/`IBignCurve`/`BigInteger Order` (тест Миллера—Рабина выполняется однократно на экземпляр параметров). Исключения `ArgumentException` математического ядра не перехватываются и не кэшируются.
- Внутренний реестр `BignCurveRegistry` с константами Прил. Б.1–Б.3 (LE), DER OID и потокобезопасной ленивой инициализацией `Lazy<BignCurveContext>`.
- Публичная фабрика `BignCurveParametersFactory` (`Get`, `GetByName`, `GetByOid`, `TryGetByName`, `TryGetByOid`).

Существующие `.cs` и `.csproj` файлы не изменялись.

## Изменённые и созданные файлы

**BelTCrypto.Core:**
- `BelTCrypto.Core/BignNamedCurve.cs`
- `BelTCrypto.Core/BignCurveParameters.cs`
- `BelTCrypto.Core/BignKeyPair.cs`
- `BelTCrypto.Core/BignValidation.cs`
- `BelTCrypto.Core/BignCurveContext.cs`
- `BelTCrypto.Core/BignCurveRegistry.cs`
- `BelTCrypto.Core/Factories/BignCurveParametersFactory.cs`

**BelTCrypto.Tests:**
- `BelTCrypto.Tests/BignCurveParametersTests.cs`

**Документы задачи:**
- `.ai/tasks/TASK-003/dev-report.md` (создан)
- `.ai/tasks/TASK-003/roadmap.md` (добавлена запись в Transition Log о завершении Workstream A; общий этап `developer` остаётся `IN_PROGRESS` до завершения потоков B, C, D)

## Соблюдение стандартов (Crypto / SOLID / производительность)

- **Криптографическая гигиена:** приватный ключ `d` в `BignKeyPair` выделен в pinned-массиве и затирается `ZeroMemory` в `Dispose()`. Временные буферы в тестах выделяются через `stackalloc`.
- **Иммутабельность и потокобезопасность:** `BignCurveParameters` копирует входные буферы и возвращает `ReadOnlySpan<byte>`; `Lazy<T>` использует режим `ExecutionAndPublication` по умолчанию; `ConditionalWeakTable` потокобезопасен и не удерживает пользовательские параметры в памяти.
- **Производительность:** разбор hex-строк встроенных кривых выполняется один раз при ленивой инициализации реестра. В горячем пути побайтовые операции (`HasTopBit`, `CompareLittleEndian`, `IsZero`, `AddOneLe64`) работают без `BigInteger` и аллокаций.
- **Стиль:** XML-doc и сообщения исключений — на русском языке со ссылками на пункты СТБ 34.101.45-2013. Внешние зависимости не добавлялись.

## Результаты сборки и тестов

- `dotnet build BelTCrypto.Net.sln --nologo` — успешно, 0 ошибок, 0 предупреждений в новых файлах (в существующем `BelTEcbCryptoService.cs` при пересборке остаётся прежний CS0067, не относящийся к задаче).
- `dotnet test BelTCrypto.Tests/BelTCrypto.Tests.csproj --filter "FullyQualifiedName~BignCurveParametersTests" --nologo` — **16/16 пройдено** (184 мс).
- `dotnet test BelTCrypto.Net.sln --no-build --nologo` — **97/97 пройдено** (81 существующий + 16 новых), 0 пропусков.

## Заметки для Workstream B, C, D (Фаза 2) и QA / DevOps

1. **Конструктор `BignKeyPair`:** `public BignKeyPair(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)` копирует `d` в собственный pinned-массив (длина `privateKey` ∈ {32, 48, 64}, иначе `ArgumentException`; длина `publicKey != 2n` → `KEY-002`). Поток C (`BignKeyService`) может передавать `stackalloc`-буфер или массив `byte[]` — двойного владения не возникает, отдельный pinned-буфер в сервисе аллоцировать не требуется.
2. **Хелперы `BignValidation`:** имена констант: `Ec001InvalidLevel`, `Ec002InvalidModulus`, `Ec003InvalidCoefficientA`, `Ec004InvalidSeedLength`, `Ec005NullPointCounter`, `Arg001OperandLength` (+ `FormatOperandLength(int n)`), `Curve001UnknownNamedCurve`, `Curve002UnknownCurve`, `Key001InvalidPrivateKey`, `Key002InvalidPublicKeyLength`, `Key003InvalidOrder`, `Key004NullRandomFill`, `Genk001InvalidHashLength`, `Genk002EmptyHashOid`, `Genk003InvalidOrder`.
3. **Самопроверка реестра (Фаза 3):** в `BignCurveRegistry` добавлено свойство `internal static Func<BignCurveParameters, bool>? SelfCheckValidator { get; set; }`. На этапе интеграции его следует назначить `BignEcParametersService.Validate` до первого обращения к реестру: при возврате `false` ленивый конструктор бросит `InvalidOperationException`.
4. **Обработка ошибок в `bign-valec`:** `BignCurveContext.TryGet(parameters, out var context)` намеренно пропускает `ArgumentException` (например, «Модуль p…» или «Кривая сингулярна…»). В `Validate` потока B этот вызов нужно обернуть в `try/catch (ArgumentException)` → `return false`.
5. **Тест AC-1:** побитовые константы, DER OID, простота `p`, `G ∈ E` и `q·G = O` проверены в `BignCurveParametersTests`; полную проверку `IBignEcParametersService.Validate` для всех трёх кривых необходимо добавить в `BignEcParametersServiceTests` (поток B).
6. **DevOps:** новых ключей конфигурации, переменных окружения, миграций БД и пакетов NuGet нет.

---

## Фаза 2. Workstreams B, C, D — алгоритмы bign-genec / bign-valec, bign-genkeypair / bign-valpubkey и bign-genk

### Сводка изменений по потокам

- **Workstream B (`bign-genec`, п. 6.1.3 / `bign-valec`, п. 6.1.4):**
  - Именованные делегаты `BignPointCountHandler` (с кооперативной отменой `CancellationToken`) и `BignSeedRejectedHandler` (уведомление до инкремента `seed`, нумерация `attempt` с 1).
  - Интерфейс `IBignEcParametersService` с двумя перегрузками `Generate` (через `pointCounter` и детерминированная с `knownOrder`, проходящим все проверки шага 7) и методом `Validate`.
  - Внутренний класс `BignEcParametersService`: проверка входов BR-3 до цикла (`EC-001..006`), вычисление `B = belt-hash(t ‖ seed) ‖ belt-hash(t ‖ (seed ⊞ 1 mod 2^64))`, `b = B̄ mod p`, отбраковка `b = 0` / невычетов / сингулярных кривых, проверка `q` (диапазон, простота, `q ≠ p`, MOV `m = 1..50`), построение канонической точки `G = (0, b^((p+1)/4) mod p)`. Математические несоответствия в `Validate` возвращают `false` без выброса исключений ядра. Публичная фабрика `BignEcParametersServiceFactory`.
- **Workstream C (`bign-genkeypair`, п. 6.2.2 / `bign-valpubkey`, п. 6.2.3):**
  - Делегат `BignRandomFillHandler`, интерфейс `IBignKeyService` (4 перегрузки `GenerateKeyPair`, 2 перегрузки `ComputePublicKey`, 2 перегрузки `ValidatePublicKey`).
  - Внутренний класс `BignKeyService`: равномерный выбор `d ∈ {1, …, q − 1}` методом отбраковки (без `% q` и обрезания битов) с затиранием отклонённых кандидатов; вычисление `Q = d·G`; проверка открытого ключа строго по двум условиям `0 ≤ x_Q, y_Q < p` (нулевая `x_Q` допустима) и уравнению кривой. Публичная фабрика `BignKeyServiceFactory` (`Create()` на системном CSPRNG и `Create(BignRandomFillHandler)` с проверкой `KEY-004`).
- **Workstream D (`bign-genk`, п. 6.3.3):**
  - Интерфейс `IBignNonceGenerator` (`Generate`, `GenerateWithBeltHash`) и фабрика `BignNonceGeneratorFactory`.
  - Внутренний класс `BignNonceGenerator`: вычисление `θ = belt-hash(OID(h) ‖ d ‖ t)`, раундовое обновление состояния `r` через `IBelTBlock` со сквозным счётчиком `uint i` (без сброса на 1 после отбраковки кандидата), проверка диапазона `0 < r̄ < q` только на итерациях `i % (2·n_w) == 0`. Встроенная константа DER OID `belt-hash` (`06092A7000020022651F51`, 11 байт) — без зависимости от кодека TASK-004. Внутренние точки для тестов: `ExecuteRound`, `GenerateCore`, `IsValidCandidate`, `ComputeTheta`.

### Созданные файлы (Фаза 2)

**Workstream B:**
- `BelTCrypto.Core/Interfaces/BignPointCountHandler.cs`
- `BelTCrypto.Core/Interfaces/BignSeedRejectedHandler.cs`
- `BelTCrypto.Core/Interfaces/IBignEcParametersService.cs`
- `BelTCrypto.Core/BignEcParametersService.cs`
- `BelTCrypto.Core/Factories/BignEcParametersServiceFactory.cs`
- `BelTCrypto.Tests/BignEcParametersServiceTests.cs`

**Workstream C:**
- `BelTCrypto.Core/Interfaces/BignRandomFillHandler.cs`
- `BelTCrypto.Core/Interfaces/IBignKeyService.cs`
- `BelTCrypto.Core/BignKeyService.cs`
- `BelTCrypto.Core/Factories/BignKeyServiceFactory.cs`
- `BelTCrypto.Tests/BignKeyServiceTests.cs`

**Workstream D:**
- `BelTCrypto.Core/Interfaces/IBignNonceGenerator.cs`
- `BelTCrypto.Core/BignNonceGenerator.cs`
- `BelTCrypto.Core/Factories/BignNonceGeneratorFactory.cs`
- `BelTCrypto.Tests/BignNonceGeneratorTests.cs`

---

## Фаза 3. Интеграция и верификация (2026-12-20)

### Исправления интеграции и тестов

1. **Синтаксис `Range`-индексаторов (Workstream B):**
   - `BelTCrypto.Core/BignEcParametersService.cs` (4 места: в `ValidateParameters` и `GenerateCore`) и `BelTCrypto.Tests/BignEcParametersServiceTests.cs` (2 места в `ComputeCoefficientB`): выражения `hashInput[2 * n..]` / `hashInput[2 * operandBytes..]` исправлены на `hashInput[(2 * n)..]` / `hashInput[(2 * operandBytes)..]` — иначе `*` связывалось с диапазоном `n..`, вызывая ошибку компиляции.
2. **Самопроверка встроенных кривых (`sa-contracts.md` §2.3, `BignCurveRegistry.cs`):**
   - `SelfCheckValidator` инициализирован делегатом `BignEcParametersService.ValidateParameters` непосредственно при объявлении свойства; в `CreateContext` предусмотрен откат `SelfCheckValidator ?? BignEcParametersService.ValidateParameters`, чтобы самопроверку нельзя было случайно отключить присваиванием `null`.
   - Циклической инициализации типов нет: `BignEcParametersService` не имеет статических полей, а `BignCurveContext` / `BignCurve` / `BignField` не обращаются к `BignCurveRegistry`. Проверка всех трёх наборов Прил. Б.1–Б.3 (включая `q·G = O`) выполняется один раз при ленивой инициализации `Lazy<BignCurveContext>` каждой кривой; при возврате `false` выбрасывается `InvalidOperationException` («Самопроверка bign-valec встроенных параметров кривой {name} не прошла.»).
3. **Исправление 4 тестов Workstream B (`BignEcParametersServiceTests.cs`):**
   - *Причина:* тесты исходили из предположения, что `b` для `seed + 1`, `seed + 2` и `seed = 00…00` (после `FF…FF`) всегда будет ненулевым квадратичным вычетом, и `pointCounter` будет вызываться на каждой итерации. На практике для `p`, `a` из Прил. Б.1 значения `b` для `seed = 60…`, `61…`, `00…00` и др. отбраковываются на шаге 5 (невычет) до вызова `pointCounter`. Производственный код вычисляет `b` строго по BR-4, что подтверждено прохождением AC-2 (все три встроенные кривые воспроизводятся побитово).
   - `Generate_NonResidueB_RejectsSeedAndIncrements`: поиск начального `seed` расширен условием, что `b(seed+1)` также проходит проверку шага 5 (ненулевой вычет + несингулярная кривая) через хелпер `IsAcceptableCoefficientB`.
   - `Generate_CompositeOrderAndOrderEqualP_RejectsSeeds` и `Generate_PointCounterFalseAndLowOrder_RejectsSeeds`: начальный `seed = 7` (для которого `b` валиден на трёх подряд идущих итерациях), поэтому отбраковка происходит строго на проверке `q` (шаг 7), а `pointCounter` вызывается ровно 3 раза.
   - `Generate_SeedWrapAround_FfToZero`: проверяет полную последовательность отбраковки `[FF…FF, 00…00]` (для обоих `b` не вычеты, что проверено явными утверждениями-предусловиями) с переходом `FF…FF → 00…00 → 01…00`, вызовом `pointCounter` один раз на `seed = 01…00` и возвратом `b(01…00)`.
   - Дополнительно в `Validate_BuiltinCurves_ReturnsTrue` добавлена проверка подключения и результата `BignCurveRegistry.SelfCheckValidator`.
4. **Исправление теста Workstream D (`BignNonceGeneratorTests.cs`):**
   - `GenerateCore_ReducedOrder_RejectsFirstCandidateAndContinuesAtCycleMultiple`: исходные наборы `hBlocks` с заглушкой `ScriptedBlock` (выход `0^128`) либо принимались раньше `4·n_w`, либо входили в цикл периодического состояния без достижения `0 < r̄ < 2^32` (зависание прогона). Векторы заменены на проверенные `[1, 0] → k=9`, `[11, 0, 9] → k=8`, `[27, 0, 2, 4] → k=13`: первый цикл (`2·n_w` раундов) отбраковывается, второй цикл (`4·n_w` раундов) принимается со сквозным счётчиком `i`. В `ScriptedBlock.Encrypt` добавлена защита от зацикливания (исключение после 100 раундов).

### Гигиена секретов и аудит AC-1..AC-14

- **`BignNonceGenerator`:** секреты `θ`, `r`, `s`, `beltOut`, `iBlock` выделяются только через `stackalloc` и затираются `CryptographicOperations.ZeroMemory` в `finally` (включая путь с исключением). Вход `OID(h) ‖ d ‖ t` при длине ≤ 512 Б размещается на стеке, при большей длине — арендуется через `ArrayPool<byte>.Shared.Rent` и затирается целиком перед возвратом в пул. В классе нет `BigInteger`, массивов `byte[]` в куче и логирования.
- **`BignKeyService`:** разделяемые временные буферы `qx`, `qy` и `stackalloc`-копия `d` при возврате `BignKeyPair` затираются в `finally`; при исключении из `BignRandomFillHandler` или вычисления `Q` выходной буфер `d` вызывающего кода также затирается. Приватный ключ в `BignKeyPair` хранится в pinned-массиве и очищается идемпотентным `Dispose()`.
- **`BignEcParametersService`:** все `stackalloc`-буферы (`t`, `hashInput`, `nextSeed`, `bWide`, `b`, `q`, `gx`, `gy`, `expectedB`, `expectedGy`) очищаются в `finally` при любом выходе (включая `OperationCanceledException`).
- **Покрытие AC-1..AC-14:** все 14 критериев приёмки подтверждены автотестами (`ba-spec.md` §9, матрица `sa-contracts.md` §7); ссылок на TASK-004 и устаревших упоминаний «Прил. Д» в новых файлах нет (везде Прил. Г.1, Г.2, Г.6, Г.7).
- **Существующий код TASK-001/002:** ни один существующий `.cs` или `.csproj` файл не изменён. Единственное предупреждение сборки CS0067 (`OnKeyRotated` в `BelTCrypto.Net/Services/BelTEcbCryptoService.cs`) существовало до задачи и не относится к TASK-003.

### Результаты сборки и тестов (Фаза 3)

- `dotnet build BelTCrypto.Net.sln --nologo` — **успешно, 0 ошибок, 1 предупреждение** (прежнее CS0067 в `BelTEcbCryptoService.cs`).
- `dotnet test BelTCrypto.Net.sln --no-build --nologo` — **176/176 пройдено, 0 не пройдено, 0 пропущено** (длительность ~3 с):
  - Существующие тесты TASK-001/002: **81/81** пройдено.
  - Workstream A (`BignCurveParametersTests`): **16/16** пройдено.
  - Workstream B (`BignEcParametersServiceTests`): **22/22** пройдено.
  - Workstream C (`BignKeyServiceTests`): **25/25** пройдено.
  - Workstream D (`BignNonceGeneratorTests`): **32/32** пройдено.

### Заметки для QA и DevOps

- Новых ключей конфигурации, переменных окружения, миграций БД и NuGet-пакетов нет.
- Для проверки самопроверки реестра QA может убедиться, что `BignCurveRegistry.SelfCheckValidator` назначен на `BignEcParametersService.ValidateParameters`, а обращение к `BignCurveParametersFactory.Get` инициализирует кривые без исключений.
- Внутренняя арифметика `BignField`/`BignCurve` на `BigInteger` (наследие TASK-002) остаётся переменной по времени выполнения — это зафиксированный техдолг TASK-002, вне объёма TASK-003.
