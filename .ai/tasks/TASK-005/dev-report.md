# TASK-005 — Отчёт разработчика

## Сводка изменений

- Реализованы bign-sign / bign-verify по п. 7.1.3/7.1.4 для случайного и детерминированного k.
- Добавлены операции bign-with-hbelt для сообщений и hspec для готовых хэш-значений.
- Добавлены эталоны Г.2/Г.3, восстановление k Г.6/Г.7, curve384v1/curve512v1 и негативные сценарии.

## Созданные файлы

- `BelTCrypto.Core/Interfaces/IBignSignatureService.cs`
- `BelTCrypto.Core/BignSignatureService.cs`
- `BelTCrypto.Core/Factories/BignSignatureServiceFactory.cs`
- `BelTCrypto.Tests/BignSignatureServiceTests.cs`

## Crypto / SOLID

- Использованы существующие IBignCurve, IBignNonceGenerator, IBignKeyService и IBignOidCodec.
- S0 сравнивается через `CryptographicOperations.FixedTimeEquals`.
- Временные копии d и k затираются в finally; выходной буфер очищается при ошибках.
- Секреты не журналируются; новых зависимостей и состояния нет.

## Сборка и тесты

- `dotnet build BelTCrypto.Net.sln --nologo` — PASS, 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo` — **233/233 PASS**, 0 failed, 0 skipped.

## Заметки для QA

- Г.3 содержит случайную подпись без опубликованного k: проверяется Verify опубликованного S, а детерминированный Г.7 проверяется через восстановленный k.
- Конфигурация, БД, миграции, переменные среды и DevOps-артефакты отсутствуют.
