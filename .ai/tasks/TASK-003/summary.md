# TASK-003 — summary.md — Параметры кривых и управление ключами bign

## Реализовано
- Параметры `bign-curve256v1`, `bign-curve384v1`, `bign-curve512v1` из Приложения Б: неизменяемая модель, поиск по имени/OID, ленивая инициализация и обязательная самопроверка через `bign-valec`.
- `bign-genec` / `bign-valec` (п. 6.1.3 / 6.1.4): построение `b` и канонической точки `G`, проверки поля, порядка, дискриминанта, MOV и `q·G = O`; детерминированная генерация по известному порядку и внешний подсчёт порядка для полного сценария.
- `bign-genkeypair` / `bign-valpubkey` (п. 6.2.2 / 6.2.3): равномерная отбраковка личного ключа, вычисление `Q = d·G`, проверка координат `0 ≤ x_Q, y_Q < p` и уравнения кривой.
- `bign-genk` (п. 6.3.3): детерминированный скаляр `k ∈ {1..q−1}` на `belt-hash` и `belt-block`, сквозной счётчик раундов и эталоны Г.6/Г.7 (с Поправкой 1).
- 95 новых NUnit-тестов; общий прогон — **176/176 PASS**, без пропусков. Все AC-1–AC-14 приняты QA.

## Изменённые модули и файлы
- `BelTCrypto.Core`: 19 новых файлов — `BignNamedCurve.cs`, `BignCurveParameters.cs`, `BignKeyPair.cs`, `BignValidation.cs`, `BignCurveContext.cs`, `BignCurveRegistry.cs`, `BignEcParametersService.cs`, `BignKeyService.cs`, `BignNonceGenerator.cs`; интерфейсы/делегаты в `Interfaces/`; фабрики `BignCurveParametersFactory`, `BignEcParametersServiceFactory`, `BignKeyServiceFactory`, `BignNonceGeneratorFactory`.
- `BelTCrypto.Tests`: новые `BignCurveParametersTests.cs`, `BignEcParametersServiceTests.cs`, `BignKeyServiceTests.cs`, `BignNonceGeneratorTests.cs`.
- Существующие файлы реализации TASK-001/TASK-002 и проект `BelTCrypto.Net` не изменялись.

## Новые контракты / API
- `IBignEcParametersService`: `Generate` (внешний подсчёт порядка или известный порядок) и `Validate`.
- `IBignKeyService`: `GenerateKeyPair`, `ComputePublicKey`, `ValidatePublicKey`.
- `IBignNonceGenerator`: `Generate`, `GenerateWithBeltHash`.
- `BignCurveParameters`, `BignNamedCurve`, `BignKeyPair : IDisposable`; личный ключ хранится в pinned-массиве и затирается при `Dispose`.
- Делегаты `BignPointCountHandler`, `BignSeedRejectedHandler`, `BignRandomFillHandler`; ошибки `EC-*`, `KEY-*`, `GENK-*`, `CURVE-*`, `ARG-001` описаны в `sa-contracts.md`.

## Известные ограничения / tech debt
- Полный подсчёт порядка кривой требует внешнего `BignPointCountHandler`; алгоритм SEA не входит в задачу.
- Унаследованная из TASK-002 арифметика `BigInteger` не обеспечивает постоянное время выполнения.
- DER OID `belt-hash` встроен как константа; общий ASN.1/OID-кодек остаётся в TASK-004, кодирование `ECParameters` — в TASK-007.

## Ключевые данные для следующих задач
- TASK-005/TASK-006 используют `IBignNonceGenerator` для одноразового скаляра и `IBignKeyService.ComputePublicKey` для открытого ключа.
- Эталоны управления ключами находятся в Приложении Г (Г.1, Г.2, Г.6, Г.7); для Г.7 применена Поправка 1 (`t` — 23 байта).
- `bign-genk` возвращает скаляр, без отображения результата в точку ЭК. Нулевая координата `x_Q` допустима при `bign-valpubkey`.

## Git и проверка
- Ветка `master`, базовый коммит `5689875`; изменения TASK-003 не закоммичены.
- `dotnet build BelTCrypto.Net.sln --nologo`: 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --nologo`: **176/176 PASS** (81 прежний + 95 новых), SDK 10.0.405.
