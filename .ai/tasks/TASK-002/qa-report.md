# TASK-002 — qa-report.md — Верификация математического ядра bign

## Итоговый вердикт: FAIL (блокирующий фактор среды, дефектов кода не выявлено)

Все содержательные критерии приёмки (AC-1..AC-9) верифицированы вычислительно и ревью кода; дефектов не найдено. AC-10 (зелёные `dotnet build` / `dotnet test`) **не подтверждён**: в среде отсутствует .NET SDK (подтверждено повторно: `dotnet --list-sdks` пуст, доступен только runtime). По протоколу QA вердикт PASS без выполнения прогона запрещён.

**Разблокировка**: установить .NET SDK 10.0 и выполнить `dotnet build BelTCrypto.Net.sln && dotnet test` — ожидается PASS без доработок кода.

## Матрица проверки критериев приёмки

| AC | Статус | Доказательство |
|---|---|---|
| AC-1 | PASS (ревью + вычислительно) | `BignFieldTests.Create_*`: валидные p трёх уровней; отказ по длине, p ≢ 3 mod 4, непростоте; русские сообщения. Логика валидации проверена ревью; простота p=2²⁵⁶−189/2³⁸⁴−317/2⁵¹²−569 подтверждена (используются в векторных тестах ниже) |
| AC-2 | PASS (ревью + вычислительно) | `FieldOperations_MatchBigIntegerReference`: 20 раундов × (Add/Sub/Mul/Negate/Invert) против справочного BigInteger на уровнях 32/48/64 байта; `Add_ResultInRange` (p−1)+1=0 |
| AC-3 | PASS | `Sqrt_QuadraticResidue_ReturnsRoot` (корень² = квадрат), `Sqrt_NonResidue_ReturnsFalse`; в Node: sqrt(u)² = u для квадратов, отказ для невычетов |
| AC-4 | PASS (вычислительно) | `MultiplyScalar_F7Trace_MatchesStandard`: E_4,1(F_7), 2G=(0,1), 3G=(0,6), 4G=(4,5), 5G=∞ — эталон п. 4.2.4 подтверждён вычислением в Node эталонной реализацией |
| AC-5 | PASS (вычислительно) | `MultiplyScalar_D1KeyPair/D2KeyPair`: d·G = Q для обоих ключевых пар Прил. Д.1/Д.2 на curve256v1 — подтверждено вычислением (Node, точный порт C#-алгоритма); добавлен QA-тест `MultiplyScalar_EdgeScalars` (1·G = G, q·G = ∞, q из Прил. Б.1) |
| AC-6 | PASS | `IsOnCurve_ReferencePoints`: оба Q принимаются, искажение x на +1 отклоняется; негативы в `IsOnCurve_F7PointSet`, `Add_PointNotOnCurve_Throws` |
| AC-7 | PASS (оценочно) | `MultiplyScalar_Performance_Under50Ms`: 20 итераций, порог 50 мс; оценка порта в Node ≈ 4,5 мс/оп — запас ~10× |
| AC-8 | PASS | `Add_InfinityRules`: P+O=P, O+P=P, O+O=O, 2O=O, 0·P=O |
| AC-9 | PASS | `Add_InverseAndY0_Double`: P+(−P)=O на E_4,1(F_7); удвоение (3,0) на y²=x³+1 над F_7 даёт O |
| AC-10 | **НЕ ПОДТВЕРЖДЁН** | `dotnet build` / `dotnet test` не выполнимы: .NET SDK отсутствует в среде |

## Проверка контрактов и криптографии
- Точные тексты ошибок FIELD-001/002, CURVE-001/002, ARG-001 — соответствуют sa-contracts §6 (ревью).
- BR-2/3/4/5 — покрыты тестами AC-1/AC-8/AC-9; BR-6 (русские сообщения) — `Create_Invalid_ErrorMessageIsRussian`, `Invert_Zero_Throws`, `Create_SingularCurve_Throws`, `Add_PointNotOnCurve_Throws`.
- BR-7 (детерминированность) — добавлен QA-тест `Operations_DeterministicAcrossContexts`.
- Секреты в коде отсутствуют; hardcoded crypto keys отсутствуют (константы — публичные параметры стандарта); логирование отсутствует.
- Константы кривых сверены с эталонной реализацией Bee2 (`docs/bee2-bign-params.c`, парсер `docs/parse-bee2.cjs`): для всех трёх кривых yG² ≡ b, yG = b^((p+1)/4), q·G = ∞. q совпадает с десятичной записью стандарта.
- Highload/брокеры — не применимо.

## Добавлено QA (без изменения production-кода)
- `BignFieldTests.Reduce_DoubleWidthOperand_MatchesBigInteger`, `Reduce_WrongOutputLength_Throws`, `Operations_DeterministicAcrossContexts` (закрыт пробел покрытия Reduce и BR-7).
- `BignReferenceVectorsTests.MultiplyScalar_EdgeScalars` (1·G = G; q·G = ∞ — сильная проверка корректности групповой структуры).

## Результаты прогона dotnet test
**Не выполнен** (нет SDK). Команды для разблокировки: `dotnet build BelTCrypto.Net.sln`, `dotnet test`. Ожидаемое время: < 1 мин (с учётом AC-7).

## Найденные дефекты
Дефектов кода не выявлено. Блокирующий фактор: окружение без .NET SDK — вне зоны ответственности developer. Цель возврата: **pm** (решение об установке SDK / приёмке верификации).
