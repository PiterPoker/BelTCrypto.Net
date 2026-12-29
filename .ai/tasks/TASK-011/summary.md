# TASK-011 — summary.md — Слой BelTCrypto.Net для brng (СТБ 34.101.47-2017)

## Реализовано

- Managed-провайдеры генераторов ПСЧ: `ManagedBrngCtrProvider`, `ManagedBrngHmacPrngProvider` (reseed), `ManagedBrngHmacProvider` с контрактным лимитом 2³² вызовов на ключ (`BRNG-NET-201`, атомарный `InMemoryBrngHmacCallTracker`).
- Сервисы с управлением состоянием: `BrngCtrCryptoService` (запрет повторной пары (K,S) — `BRNG-NET-202`, авто-ротация с событием `OnRotated`), `BrngHmacPrngCryptoService` (событие `OnReseeded`, обнуление pinned-буфера в `Dispose`), сервисы одноразовых паролей `OtpHotpService` / `OtpTotpService` / `OtpOcraService` с окнами верификации, защитой от replay и константным по времени сравнением паролей.
- Фабрики как единственная точка создания: `BrngManagedProviderFactory`, `BrngServiceFactory`, `OtpServiceFactory`; все секреты — только как `ISecureCryptoKey` (XOR-маска в pinned-массивах, размаскировка в `stackalloc` + `ZeroMemory` в `finally`).
- 60 новых тестов NUnit (59 dev + 1 qa), включая побитовый паритет с Core и тесты криптогигиены памяти.

## Изменённые модули и файлы

- Новые: `BelTCrypto.Net/Providers/ManagedBrng*.cs`, `BelTCrypto.Net/Services/Brng*CryptoService.cs`, `Otp*Service.cs`, `OtpPasswordComparer.cs`, `OtpServiceValidation.cs`, `BelTCrypto.Net/Interfaces/IManagedBrng*.cs`, `IOtp*Service.cs`, `BelTCrypto.Net/Factories/Brng*.cs`, `OtpServiceFactory.cs`, `InMemoryBrngHmacCallTracker.cs`, 7 тестовых файлов в `BelTCrypto.Tests/`.
- Изменённые: `ISecureCryptoKey` (свойство `Length`), `SecureCryptoKey` (снято 32-байтное ограничение ключа), `BelTCrypto.Net.csproj` (`InternalsVisibleTo` для тестов).
- `BelTCrypto.Core` не изменялся (проверено QA и PM).

## Контракты и API

- Коды ошибок `BRNG-NET-101…106` (валидация) и `BRNG-NET-201/202` (квота/повторная пара (K,S)); лимит `BrngHmacCallLimit = 2³²`; события ротации с uint-маркером.

## Известные ограничения / техдолг

- Лимит HMAC — временное соглашение до профильного стандарта (зафиксировано в concept.md).
- Low: `BrngCtrCryptoService.Reseed` не проверяет длину пары до записи (фактическая проверка — при генерации, `BRNG-NET-106`).
- Low: при флаге C OCRA replay caller'ского счётчика не детектируется (задокументировано в XML-doc).

## Верификация

- `dotnet build` — 0 ошибок/предупреждений; `dotnet test` — 491/491 (подтверждено PM 2026-12-29).
- QA: PASS по AC-1..AC-10 (`qa-report.md`).

## Git

- Ветка: `master`; коммит: `d493f2e` (выполнен от имени pm-agent.ai).
