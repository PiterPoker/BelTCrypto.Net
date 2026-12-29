# TASK-011 — dev-report.md — Слой BelTCrypto.Net для brng (СТБ 34.101.47-2017)

## Сводка изменений

Реализован высокоуровневый слой `BelTCrypto.Net` для brng строго по `arch-plan.md` и `sa-contracts.md`:

- Управляемые провайдеры PRNG-CTR (`IManagedBrngCtrProvider`), PRNG-HMAC (`IManagedBrngHmacPrngProvider`) и HMAC (`IManagedBrngHmacProvider`) — stateless-обёртки над Core, валидация BRNG-NET-106, размаскировка ключей в `stackalloc`-буферы с `ZeroMemory` в `finally`.
- HMAC-провайдер с контрактным лимитом 2³² вызовов на ключ: константа `BrngHmacCallLimit` в контрактном интерфейсе, process-wide `InMemoryBrngHmacCallTracker` по `ISecureCryptoKey.Id` (новый провайдер на том же ключе лимит не сбрасывает), исчерпание → `CryptographicException` (BRNG-NET-201).
- Сервисы OTP: HOTP/TOTP/OCRA. Генерация stateless, верификация stateful (серверный счётчик по модулю 2⁶⁴, окна синхронизации, replay-защита через bounded `SortedSet<ulong>` с вытеснением наименьших, константное сравнение строк `OtpPasswordComparer`).
- Сервисы PRNG: `BrngCtrCryptoService` (флаг использования пары (K,S) по `(key.Id, seed.Id)`, BRNG-NET-202 при повторе, `autoRotate` с внутренней синхропосылкой через `RandomNumberGenerator`, событие `OnRotated` с uint-маркером) и `BrngHmacPrngCryptoService` (цепочка состояний по п. 6.3, стан в pinned-массиве 32 байта, `Reseed` → `OnReseeded`, обнуление в `Dispose`).
- Фабрики `BrngManagedProviderFactory`, `OtpServiceFactory`, `BrngServiceFactory` — единственная точка создания; Core-алгоритмы создаются один раз через Core-фабрики.
- `ISecureCryptoKey` расширен свойством `int Length`; из `SecureCryptoKey` снято 32-байтное ограничение (валидация перенесена в провайдеры/сервисы по sa §6).

Изменений в `BelTCrypto.Core` нет (проверено `git diff --name-only -- BelTCrypto.Core` → пусто). Новых NuGet-зависимостей нет.

## Изменённые и созданные файлы

Изменены (4):
- `BelTCrypto.Net/Interfaces/ISecureCryptoKey.cs` — +`Length`.
- `BelTCrypto.Net/SecureCryptoKey.cs` — снято 32-байтное ограничение, XML-doc.
- `BelTCrypto.Net/BelTCrypto.Net.csproj` — `InternalsVisibleTo("BelTCrypto.Tests")` (для теста маскирования pinned-массива, AC-7).

Созданы (Net, 16):
- `Interfaces/`: `IManagedBrngCtrProvider.cs`, `IManagedBrngHmacPrngProvider.cs`, `IManagedBrngHmacProvider.cs`, `IOtpHotpService.cs`, `IOtpTotpService.cs`, `IOtpOcraService.cs`.
- `Providers/`: `ManagedBrngCtrProvider.cs`, `ManagedBrngHmacPrngProvider.cs`, `ManagedBrngHmacProvider.cs`.
- `Services/`: `OtpHotpService.cs`, `OtpTotpService.cs`, `OtpOcraService.cs`, `OtpPasswordComparer.cs`, `OtpServiceValidation.cs`, `BrngCtrCryptoService.cs`, `BrngHmacPrngCryptoService.cs`.
- `InMemoryBrngHmacCallTracker.cs`, `Factories/BrngManagedProviderFactory.cs`, `Factories/OtpServiceFactory.cs`, `Factories/BrngServiceFactory.cs`.

Созданы (Tests, 7): `ManagedBrngProvidersIntegrationTests.cs`, `BrngHmacCallLimitTests.cs`, `OtpServicesIntegrationTests.cs`, `BrngCtrCryptoServiceTests.cs`, `BrngHmacPrngCryptoServiceTests.cs`, `SecureCryptoKeyMaskingTests.cs`, `BrngNetValidationTests.cs`.

## Соблюдение стандартов

- **Crypto hygiene:** все секреты — только `ISecureCryptoKey`; размаскировка в `stackalloc` (фиксированные буферы 32/257 байт, срез под фактическую длину) + обязательный `ZeroMemory` в `finally`; стан PRNG-HMAC и внутренняя синхропосылка ротации — pinned-массивы с обнулением в `Dispose`; ключевой материал не логируется, сообщения — только коды BRNG-NET-xxx.
- **SOLID/KISS:** реализации провайдеров/OTP-сервисов `internal sealed`, сервисы PRNG — `public sealed` с `internal`-конструкторами (arch §7.3); единственная точка создания — фабрики; без мок-фреймворков.
- **Конкурентность:** `lock` вокруг мутабельного состояния сервисов (sa-решение №2 — безопасная сериализация); атомарный лимит HMAC — `ConcurrentDictionary.AddOrUpdate`.
- **Highload:** брокеры/персистентность не применимы (sa §3); на горячем пути — `Span<T>`/`stackalloc`, аллокаций в куче нет (кроме буферов состояния сервисов).

## Результаты сборки и тестов

- `dotnet build` — 0 ошибок (предупреждение CS0067 про `OnKeyRotated` — существующее, не от этой задачи).
- `dotnet test` — **490/490 зелёные** (431 существующих + 59 новых).

## Заметки для QA и DevOps

- **BRNG-NET-101/102** (формат/границы описателя OCRA) возникают на стороне Core-парсера `OcraDescriptor.Create` (Core заморожен, сообщения без кода); Net-слой фиксирует **BRNG-NET-104** (несоответствие флагов описателя входам) в `OtpOcraService.Verify` до вызова Core. Тесты `BrngNetValidationTests.OcraDescriptor_*` покрывают форматные отклонения как `ArgumentException`.
- **Особенность OCRA Verify:** при флаге C и поданном `counter` replay не детектируется (сервер полагается на вход caller'а); в серверном режиме (без `counter`, проверяется C_server+1) replay отклоняется. Без флагов C и T состояние сервиса не ведётся.
- **`BrngHmacCallLimit` = 2³²** — фактический исчерпание лимита не воспроизводится в тестах (процессно недостижимо); покрыто декрементом `RemainingCalls` и разделяемостью между провайдерами.
- **`RemainingCalls`** до первого вызова на провайдере возвращает полный лимит (провайдер ещё не привязан к Id ключа); привязка — после первого `ComputeMac`/`VerifyMac`.
- Лимит HMAC — process-wide singleton: в пределах одного процесса лимит общий для всех провайдеров на одном `Id` (тесты используют свежие ключи).
- Hot-reload/конфигурация/миграции/DevOps-артефакты отсутствуют (библиотека).
