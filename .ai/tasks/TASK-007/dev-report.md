# TASK-007 — Отчёт разработки bign-ibs

## Сводка изменений

- Реализованы извлечение `(e, R)` по В.2.3, случайная и детерминированная выработка по В.2.4, проверка по В.2.5.
- Добавлены операции bign-ibs-with-hbelt и операции hspec с готовыми `H0/H` и строгой проверкой DER OID(h).
- Поддержаны curve256v1/curve384v1/curve512v1; hbelt ограничен curve256v1 требуемой длиной belt-hash.
- Реализованы очистка выходов при отказе, затирание временных `e/k/scalar`, `FixedTimeEquals`, проверка пересечений и отбраковка `k` с пределом 1024 попытки.
- Эталоны Г.8, Г.9, Г.10 пройдены; полный прогон — **258/258 PASS**.

## Изменённые и созданные файлы

- `BelTCrypto.Core/Interfaces/IBignIdentitySignatureService.cs` — публичный контракт.
- `BelTCrypto.Core/BignIdentitySignatureService.cs` — внутренняя реализация.
- `BelTCrypto.Core/Factories/BignIdentitySignatureServiceFactory.cs` — создание с RNG по умолчанию или заданным обработчиком.
- `BelTCrypto.Tests/BignIdentitySignatureTests.cs` — 16 тестов: эталоны, круговые сценарии, формат, ошибки и границы.
- `.ai/tasks/TASK-007/` — ba-spec, sa-contracts, arch-plan, dev-report и roadmap.

Существующие файлы реализации и `.csproj` не изменялись.

## Соблюдение стандартов

- Сохранена схема `public interface + internal implementation + static factory`; состояния вызовов нет.
- Использованы существующие `IBignCurve`, `IBignKeyService`, `IBignNonceGenerator`, `IBignOidCodec`, `IBelTHash` и `BignMath`.
- Секреты не логируются и не включаются в ошибки; временные копии затираются в `finally`.
- Асинхронность, БД, брокеры, конфигурация, миграции и DevOps-изменения отсутствуют.
- Наследованное ограничение: `BigInteger` и аффинные операции не обеспечивают постоянное время секретных вычислений.

## Результаты сборки и тестов

- `dotnet build BelTCrypto.Net.sln --nologo`: **0 ошибок, 1 предупреждение**. Предупреждение CS0067 относится к ранее существующему неиспользуемому событию `BelTCrypto.Net/Services/BelTEcbCryptoService.cs:15` и не связано с TASK-007.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **258 пройдено, 0 не пройдено, 0 пропущено**.
- `git diff --check`: ошибок нет; только стандартное предупреждение LF -> CRLF для roadmap.
- Ветка `master`, базовый HEAD `d8f41e1`; коммит не создавался.

## Заметки для QA и DevOps

- Проверить AC-1…18 по `ba-spec.md` и матрице `sa-contracts.md`.
- Отдельно оценить покрытие IBS-007 (`V=O`): реализация содержит явные отказы, но прямого тестового вектора для вырожденной точки нет.
- Новых настроек, секретов, зависимостей и действий развёртывания нет.
