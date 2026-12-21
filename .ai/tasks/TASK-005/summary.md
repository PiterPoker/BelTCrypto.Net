# TASK-005 — ЭЦП bign-sign / bign-verify

## Реализовано

- Добавлены bign-sign и bign-verify по СТБ 34.101.45-2013, п. 7.1: случайный k и детерминированный bign-genk.
- Поддержаны bign-with-hbelt для сообщений и bign-with-hspec через готовое H и DER OID(h), включая curve384v1/curve512v1.
- Эталон Г.2 совпадает побитово, Г.3 успешно проверяется, k для Г.6/Г.7 восстанавливается к ожидаемым значениям.
- Реализованы отклонения неверной длины, S1>=q, невалидного Q, R=O, изменённых входов и очистка временных d/k.
- QA приняла AC-1…AC-15; полный прогон — **233/233 PASS**.

## Изменённые модули и файлы

- `BelTCrypto.Core/Interfaces/IBignSignatureService.cs` — новый публичный контракт.
- `BelTCrypto.Core/BignSignatureService.cs` — внутренняя реализация.
- `BelTCrypto.Core/Factories/BignSignatureServiceFactory.cs` — фабрика.
- `BelTCrypto.Tests/BignSignatureServiceTests.cs` — эталонные, круговые и негативные тесты.
- `.ai/tasks/TASK-005/` — concept, roadmap, BA/SA/architecture/dev/QA-отчёты и summary.

## Новые контракты / API

- `IBignSignatureService`: `SignHash` (случайный и детерминированный), `VerifyHash`, `Sign`, `SignDeterministic`, `Verify`.
- `BignSignatureServiceFactory.Create()` и `Create(BignRandomFillHandler)`.
- Ошибки SIGN-001…SIGN-007 описаны в `sa-contracts.md`.
- Новых зависимостей, БД, миграций и конфигурации нет.

## Известные ограничения / tech debt

- Внешние h с длиной 384/512 бит поставляются готовым хэш-значением; их алгоритмы не реализованы.
- ASN.1-контейнеры и защищённое хранение ключей остаются в TASK-008.
- Унаследованная арифметика BigInteger не обеспечивает постоянное время для секретных вычислений.
- Коммит реализации: `9338c0b` (`feat: implement bign digital signatures`).

## Git и проверка

- Ветка `master`; базовый HEAD `e525794`.
- Build: 0 ошибок, 0 предупреждений; test: 233/233 PASS, 0 skipped.
- `git diff --check`: ошибок нет.

## Источники

- `docs/bign-2.96/spec/071Sign.tex`, п. 7.1.
- `docs/bign-2.96/spec/94Test.tex`, Приложение Г.2/Г.3/Г.6/Г.7.
- `docs/bign-2.96/spec/95ASN.tex`, Приложение Д.
- `docs/bee2/src/crypto/bign/bign_sign.c`, bignSignEc/bignSign2Ec/bignVerifyEc.
