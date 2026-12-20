# TASK-003 — qa-report.md

**Дата проверки:** 2026-12-20  
**Итоговый вердикт:** **PASS**

Реализация принята. Все критерии AC-1–AC-14 проверены код-ревизией и выполненными NUnit-тестами. Дефектов, блокирующих приёмку, не найдено. Дополнительные тесты не потребовались.

## 1. Матрица проверки критериев приёмки

| AC | Статус | Доказательства проверки |
|---|---|---|
| **AC-1. Встроенные параметры кривых** | **PASS** | `BignCurveParametersTests.Get_BuiltinCurves_MatchStandardConstants` побитово проверяет `l`, `p`, `a`, `b`, `seed`, `Gx = 0`, `Gy`, `q`, `h = 1`, DER OID для трёх кривых в little-endian, а также `q·G = O`. `BignEcParametersServiceTests.Validate_BuiltinCurves_ReturnsTrue` подтверждает полный `bign-valec` и подключённую самопроверку реестра для всех трёх наборов. |
| **AC-2. Построение b и G в bign-genec** | **PASS** | `Generate_WithKnownOrder_ReproducesBuiltinCurve` воспроизводит константы Прил. Б.1–Б.3 и выполняет `Validate` результата. `Generate_WithPointCounter_ReproducesBuiltinCurve` дополнительно проверяет делегат подсчёта порядка и входные `(p, a, b)`. Реализация вычисляет два `belt-hash`, `B mod p` и канонический `Gy = Sqrt(b)` в `BignEcParametersService.cs`. |
| **AC-3. Валидация входов bign-genec** | **PASS** | Тесты `Generate_InvalidLevel_ThrowsEc001BeforePointCounter`, `Generate_InvalidModulusP_ThrowsEc002BeforePointCounter`, `Generate_InvalidCoefficientA_ThrowsBeforePointCounter`, `Generate_InvalidSeedLength_ThrowsEc004BeforePointCounter`, `Generate_NullPointCounter_ThrowsEc005`, `Generate_InvalidKnownOrderLength_ThrowsEc006` проверяют русскоязычные ошибки и отсутствие вызова `pointCounter` до завершения предварительной валидации. |
| **AC-4. Перебор seed** | **PASS** | `Generate_NonResidueB_RejectsSeedAndIncrements`, `Generate_CompositeOrderAndOrderEqualP_RejectsSeeds`, `Generate_PointCounterFalseAndLowOrder_RejectsSeeds`, `Generate_OrderFailingMovCheck_RejectsSeed` подтверждают отбраковку и продолжение цикла. `Generate_SeedWrapAround_FfToZero` проверяет `FF…FF → 00…00 → 01…00`. Отмена до цикла и во время перебора проверена отдельными тестами `Generate_PreCancelledToken_ThrowsOperationCanceledBeforePointCounter` и `Generate_CancellationDuringLoop_ThrowsOperationCanceled`. |
| **AC-5. Негативные случаи bign-valec** | **PASS** | `Validate_Mutants_ReturnFalseWithoutThrowing` проверяет 19 мутантов: составные `p/q`, `p mod 4`, диапазоны `p/q`, `q = p`, MOV, `a/b` вне диапазона, неверные `b/seed`, сингулярность, невычет, `Gx`, противоположный/изменённый `Gy`, `q·G ≠ O`. `Validate_InvalidFormat_ThrowsArgumentException` покрывает форматные ошибки. Математические ошибки ядра переводятся в `false` в `BignEcParametersService.ValidateParameters`. |
| **AC-6. Генерация ключевой пары** | **PASS** | `GenerateKeyPair_AllBuiltinCurves_ProducesValidDistinctPairs` проверяет все три кривые, диапазон `d`, `Q = d·G`, длины, валидность и различие последовательных пар. `GenerateKeyPair_RejectedCandidates_WipesAndRetriesUntilValid` подтверждает отбраковку `0`, `q`, `2^(2l)-1` и затирание кандидата перед повтором. |
| **AC-7. Эталоны Г.1/Г.2 и границы d** | **PASS** | `ComputePublicKey_AppendixG1AndG2Vectors_MatchStandard` даёт побитовое совпадение с Г.1 и Г.2. `ComputePublicKey_BoundaryScalars_MatchBasePointOrOpposite` проверяет `d = 1` и `d = q−1` на всех кривых. `ComputePublicKey_OutOfRangePrivateKeys_ThrowsKey001` отклоняет `0`, `q`, `q+1`, максимум с русским сообщением. |
| **AC-8. Позитивный bign-valpubkey** | **PASS** | `ValidatePublicKey_BasePointAndOpposite_AllCurves_ReturnsTrue` принимает `G` и `(0, p−Gy)` на всех кривых, включая нулевую `x`. `ValidatePublicKey_ReferenceAndGeneratedPoints_ReturnsTrue` принимает Q из Г.1, R из Г.2 и сгенерированный ключ в обеих формах API. |
| **AC-9. Негативный bign-valpubkey** | **PASS** | `ValidatePublicKey_TamperedAndOutOfFieldPoints_ReturnsFalse` проверяет изменения координат на ±1, `p`, максимум поля и `(0,0)` без исключений. `ValidatePublicKey_InvalidBufferLengths_ThrowsKey002AndArg001` проверяет ошибки длины на всех кривых и русские сообщения `KEY-002`/`ARG-001`. |
| **AC-10. bign-genk, Прил. Г.6** | **PASS** | `Generate_VectorG6_MatchesStandardThetaAndNonce` проверяет DER OID belt-hash, `θ = D61E3A91…9BD6C20C`, `k = 829614D8…AE97111E`, диапазон `k` и эквивалентность `Generate`/`GenerateWithBeltHash` при пустом `t`. Константы дополнительно сверены с `docs/bign-spec296.txt`. |
| **AC-11. bign-genk, Прил. Г.7, поправка 1** | **PASS** | `Generate_VectorG7WithErrata1_MatchesStandardThetaAndNonce` использует `t` ровно 23 байта и подтверждает `θ = AE443163…4ED33648`, `k = 7ADC8713…A3583107`. Значения сверены с таблицей Г.7 и текстом Поправки 1 в `docs/bign-spec296.txt`. |
| **AC-12. Раунды bign-genk, n_w = 2,3,4** | **PASS** | 15 случаев `ExecuteRound_SingleRound_MatchesBr12Formulas` проверяют одиночный раунд, включая LE-счётчик. `ExecuteRound_FullCycleOf2NwRounds_MatchesBelTWideBlockEncrypt` сравнивает полный цикл с `belt-wbl` для трёх размеров. `GenerateCore_SmallOrder_RejectsOnlyAtCycleBoundariesWithContinuousCounter` проверяет `r = 0`, `r ≥ q`, запрет выхода вне границы цикла и сквозной `i`; три случая `GenerateCore_ReducedOrder_RejectsFirstCandidateAndContinuesAtCycleMultiple` проверяют повторный цикл для всех `n_w`. |
| **AC-13. Валидация и детерминированность bign-genk** | **PASS** | `Generate_BoundaryHashValues_AllLevels_InRangeAndDeterministic` проверяет все три уровня, `H = 0/q−1/q/max`, `d = 1/q−1`, диапазон и повторяемость. `Generate_ChangedInputs_ChangeNonce` проверяет изменение каждого входа. `Generate_InvalidOrderLengthOrTopBit_ThrowsGenk003` и `Generate_InvalidKeyHashLengthOrOid_ThrowsContractErrors` покрывают `q`, `d`, `H`, `k`, пустой OID и сообщения об ошибках. |
| **AC-14. Гигиена, независимость, регрессии** | **PASS** | Полная сборка и 176/176 тестов успешны, пропусков нет. `BignNonceGenerator` затирает `θ`, `r`, рабочие блоки в `finally`; вход хэша очищается и на стеке, и во всём арендованном массиве `ArrayPool`. `BignKeyService` затирает временные буферы и незавершённый `d`; `BignKeyPair.Dispose` проверен отражением фактического обнуления pinned-массива. `GenerateKeyPair_WhenRandomFillThrows_WipesOutputPrivateKey` покрывает исключение. Встроенный OID используется без TASK-004. Логирования секретов нет. |

## 2. Проверка контрактов и криптографии

- Публичные интерфейсы, делегаты, модели и фабрики соответствуют `sa-contracts.md`; реализации сервисов объявлены `internal`, создание выполняется через фабрики.
- Все целые числа и координаты используют little-endian. Константы трёх кривых совпадают с Приложением Б, включая `a = p−3`, нулевую `Gx` и `h = 1`.
- `bign-genec` выполняет предварительную проверку `p/a/seed/l`, вычисление `b` через два `belt-hash`, проверки вычета, дискриминанта, простоты и диапазона `q`, `q ≠ p`, MOV для `m = 1..50`; внешний подсчёт порядка реализован согласованным делегатом с `CancellationToken`.
- `bign-valec` различает форматные ошибки (`ArgumentException`) и математически некорректные параметры (`false`), требует канонический корень `Gy` и проверяет `q·G = O`.
- `bign-genkeypair` использует равномерную отбраковку без приведения по модулю. `bign-valpubkey` реализует ровно диапазон координат и уравнение кривой; нулевые координаты допускаются.
- `bign-genk` не использует отображение в точку ЭК. Реализованы скалярный результат, раунды `belt-block`, проверка кандидата только на кратных `2·n_w` итерациях и сквозной счётчик после отбраковки.
- Проверены границы стекового и pooled-входа `ComputeTheta`; тест `ComputeTheta_StackAndPooledInputs_MatchDirectHash` подтверждает корректность для `t` длиной 0, 469 и 1024 байта.
- Тесты производительности `GenerateAndValidate_Curve256V1_AverageUnder50Ms` и `GenerateWithBeltHash_Curve256V1_AverageUnder50Ms` прошли порог 50 мс.
- Сетевые вызовы, брокеры, очереди, БД, миграции и идемпотентность сообщений к задаче не относятся.

## 3. Отсутствие изменений предыдущих задач

Проверка `git status --short`, `git diff --stat` и `git diff --name-only` показала, что новые файлы TASK-003 добавлены аддитивно. Изменения существующих `.cs`/`.csproj` файлов TASK-001/TASK-002 и проекта `BelTCrypto.Net` отсутствуют. Существующие 81 тест проходят в составе общего прогона.

## 4. Команды и результаты

Выполнено из корня `C:/Users/tema5/documents/BelTCrypto`:

```bash
"/c/Program Files/dotnet/dotnet" build BelTCrypto.Net.sln --nologo
```

Результат: **успешно, 0 ошибок, 0 предупреждений**.

```bash
"/c/Program Files/dotnet/dotnet" test BelTCrypto.Net.sln --nologo
```

Результат: **всего 176; пройдено 176; не пройдено 0; пропущено 0**.

Распределение новых тестов TASK-003:

- `BignCurveParametersTests` — 16/16;
- `BignEcParametersServiceTests` — 22/22;
- `BignKeyServiceTests` — 25/25;
- `BignNonceGeneratorTests` — 32/32;
- итого новых — 95/95;
- существующих — 81/81.

Дополнительных тестов QA не добавлял. `roadmap.md` не изменялся. Коммиты не создавались.

## 5. Найденные дефекты

Блокирующих и неблокирующих дефектов в рамках AC-1–AC-14 не выявлено. Возврат разработчику не требуется.
