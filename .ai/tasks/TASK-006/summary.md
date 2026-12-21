# TASK-006 — Транспорт ключа bign-keytransport

## Реализовано

- Добавлены создание и разбор токена по СТБ 34.101.45-2013, п. 7.2: R=kG, theta из kQ/dR, belt-kwp.
- Эталон Г.4 совпадает побитово и разбирается; Г.5 успешно и повторно разбирается.
- Поддержаны все встроенные кривые и X произвольной длины от 16 байт.
- Реализованы отклонения невалидных Q/d, короткого токена, несуществующей R, повреждений и неверного I с очисткой выхода.
- Исправлено ограничение BelTKwp.Unprotect на кратность 16 байтам. QA приняла AC-1…AC-14; **242/242 PASS**.

## Изменённые файлы

- `BelTCrypto.Core/Interfaces/IBignKeyTransport.cs`
- `BelTCrypto.Core/BignKeyTransport.cs`
- `BelTCrypto.Core/Factories/BignKeyTransportFactory.cs`
- `BelTCrypto.Core/BelTKwp.cs`
- `BelTCrypto.Tests/BignKeyTransportTests.cs`
- `.ai/tasks/TASK-006/` — все этапные артефакты и summary.

## Новые контракты / API

- `IBignKeyTransport.Wrap` и `TryUnwrap`.
- `BignKeyTransportFactory.Create()` и `Create(BignRandomFillHandler)`.
- Ошибки TRANS-001…TRANS-007 описаны в `sa-contracts.md`.
- Новых зависимостей, БД и конфигурации нет.

## Ограничения / tech debt

- ASN.1 KeyTransRecipientInfo остаётся в TASK-008.
- Отдельный DH API не добавляется.
- Унаследованная арифметика BigInteger не обеспечивает постоянное время секретных вычислений.
- Коммит реализации: `6fa90f1` (`feat: implement bign key transport`), автор `pm-agent.ai`.

## Git и проверка

- Ветка `master`; базовый HEAD `e39f3ad`.
- Build: 0 ошибок, 0 предупреждений; tests: 242/242 PASS, 0 skipped.
- `git diff --check`: ошибок нет.

## Источники

- `docs/bign-2.96/spec/072Transport.tex`, п. 7.2.
- `docs/bign-2.96/spec/94Test.tex`, Г.4/Г.5.
- `docs/bee2/src/crypto/bign/bign_keyt.c`, bignKeyWrapEc/bignKeyUnwrapEc.
