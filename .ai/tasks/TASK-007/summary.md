# TASK-007 — Идентификационная подпись bign-ibs

## Реализовано

- Добавлены извлечение пары `(e, R)` по В.2.3, случайная и детерминированная выработка по В.2.4 и проверка по В.2.5 СТБ 34.101.45-2013.
- Поддержаны bign-ibs-with-hspec и bign-ibs-with-hbelt, все встроенные кривые; для hspec принимаются готовые `H0/H` и DER OID(h).
- Эталоны Г.8, Г.9 и Г.10 совпадают; реализованы очистка выходов, затирание временных секретов, `FixedTimeEquals` и отбраковка одноразового ключа.
- QA приняла AC-1…AC-18; повторный полный прогон — **258/258 PASS**, сборка — 0 ошибок, 0 предупреждений.

## Изменённые модули и файлы

- `BelTCrypto.Core/Interfaces/IBignIdentitySignatureService.cs` — новый публичный контракт.
- `BelTCrypto.Core/BignIdentitySignatureService.cs` — внутренняя реализация.
- `BelTCrypto.Core/Factories/BignIdentitySignatureServiceFactory.cs` — фабрика.
- `BelTCrypto.Tests/BignIdentitySignatureTests.cs` — 16 эталонных, круговых и негативных тестов.
- `.ai/tasks/TASK-007/` — concept, roadmap, BA/SA/architecture/dev/QA-отчёты и summary.

## Новые контракты / API / схемы / конфиги

- `TryExtractHash`/`TryExtract`, `SignHash` (случайный и детерминированный), `Sign`/`SignDeterministic`, `VerifyHash`/`Verify`.
- `BignIdentitySignatureServiceFactory.Create()` и `Create(BignRandomFillHandler)`.
- Ошибки IBS-001…IBS-008 и размеры буферов описаны в `sa-contracts.md`.
- Подпись передаётся с `R` как `S || R`; отдельный контейнерный API не добавлен.
- Новых зависимостей, БД, миграций, настроек и секретов нет.

## Известные ограничения / tech debt

- Встроенное хэширование ограничено belt-hash; hbelt доступен на curve256v1, для больших кривых hspec использует готовые хэш-значения нужной длины.
- Генерация мастер-ключей, выпуск подписи идентификатора и инфраструктура доверенной стороны остаются вне библиотеки.
- Прямого тестового вектора `V=O` нет; отказы IBS-007 подтверждены аудитом кода.
- Унаследованная арифметика `BigInteger` не обеспечивает постоянное время секретных вычислений.

## Git и проверка

- Ветка: `master`; базовый HEAD `d8f41e1`; коммит реализации `a133e82` (`feat: implement bign identity signatures`), автор `pm-agent.ai`.
- `dotnet build BelTCrypto.Net.sln --nologo`: 0 ошибок, 0 предупреждений при финальном QA-прогоне.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **258/258 PASS**, 0 skipped.
- `git diff --check`: ошибок нет; только стандартное предупреждение LF -> CRLF для roadmap.

## Источники

- `docs/bign-2.96/spec/93IBS.tex`, Приложение В, В.2.3–В.3.
- `docs/bign-2.96/spec/94Test.tex`, Г.8–Г.10.
- `docs/bign-2.96/spec/95ASN.tex`, Приложение Д.
- `docs/bee2/src/crypto/bign/bign_ibs.c`; `docs/bee2/test/crypto/bign_test.c`.
