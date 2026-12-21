# TASK-002 — summary.md — Математическое ядро bign (арифметика F_p и ЭК)

## Реализовано
- Конечное поле F_p (p простое, p ≡ 3 mod 4, длина 256/384/512 бит): Add/Sub/Mul/Reduce/Negate/Invert/Sqrt/IsQuadraticResidue; валидация модуля (Миллер-Рабин, 12 баз).
- Эллиптические кривые y² = x³ + ax + b: проверка точки (п. 6.2.3), сложение/удвоение в аффинных координатах (п. 4.2.4), скалярное умножение в якобиановых координатах (одна инверсия).
- Публичный API — little-endian октетные строки; конкретные классы `internal`; фабрики `BignFieldFactory` / `BignCurveFactory`.
- 16 NUnit-тестов (в т.ч. эталоны Прил. Г.1/Г.2, q·G = ∞, E_4,1(F_7), порог производительности 50 мс — фактически < 1 мс/оп в CI).

## Изменённые модули и файлы
- `BelTCrypto.Core`: `BignMath.cs`, `BignField.cs`, `BignCurve.cs`, `BignPoint.cs`, `Interfaces/IBignField.cs`, `Interfaces/IBignCurve.cs`, `Factories/BignFieldFactory.cs`, `Factories/BignCurveFactory.cs` (все новые).
- `BelTCrypto.Tests`: `BignHex.cs`, `BignFieldTests.cs`, `BignCurveTests.cs`, `BignReferenceVectorsTests.cs` (все новые).
- Существующий код не изменялся.

## Новые контракты / API
- `IBignField` (ModulusLengthBits, Add, Sub, Mul, Reduce, Negate, Invert, Sqrt, IsQuadraticResidue).
- `IBignCurve` (IsOnCurve, Add, Double, MultiplyScalar — точка на бесконечности через флаги).
- Коды ошибок: FIELD-001, FIELD-002, CURVE-001, CURVE-002, ARG-001 (тексты — в sa-contracts §6).

## Известные ограничения / tech debt
- Внутреннее представление — `System.Numerics.BigInteger`: не постоянное время, аллокации в куче (согласовано arch-plan; для секретных скаляров допустимо до выноса в замену на Montgomery — отдельный TASK при необходимости).
- Для тестов малых кривых внутренний конструктор `BignField(BigInteger)` обходит проверку битовой длины (публичная фабрика проверяет строго).

## Ключевые данные для следующих задач
- Верифицированные константы трёх кривых (Прил. Б) — в `BignReferenceVectorsTests.cs` и парсер `docs/parse-bee2.cjs` + `docs/bee2-bign-params.c` (Bee2, Apache-2.0). q = 2²⁵⁶ − 51359303463308904523350978545619999225 (curve256v1).
- Для последующих задач использовать читаемый TeX-текст `docs/bign-2.96/spec/` и контрольные примеры Приложения Г; независимая реализация и векторы — `docs/bee2/test/crypto/bign_test.c`.

## Git
- Коммит реализации: `84dce3f` (ветка `master`), фикс TestBit + артефакты QA — в следующем коммите.
- `dotnet test`: 81/81 PASS (SDK 10.0.405).
