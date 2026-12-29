# TASK-011 — qa-report.md — Слой BelTCrypto.Net для brng (СТБ 34.101.47-2017)

Дата верификации: 2026-12-29. Верифицируются `dev-report.md` против `ba-spec.md` (AC-1..AC-10), `sa-contracts.md` (§1–§8) и `arch-plan.md`.

## 1. Итоговый вердикт: **PASS**

`dotnet build` — 0 ошибок, 0 предупреждений. `dotnet test` — **491/491 зелёные** (431 существующих регрессионных + 59 новых от developer + 1 добавлен QA). Изменений в `BelTCrypto.Core` нет (подтверждено `git status`/diff — см. AC-10). Новых NuGet-зависимостей нет.

## 2. Матрица проверки критериев приёмки

| AC | Статус | Доказательства |
|---|---|---|
| AC-1 (провайдеры PRNG-CTR/PRNG-HMAC/HMAC, сервисы HOTP/TOTP/OCRA, ротация с событием) | PASS | `ManagedBrng*Provider.cs`, `Otp*Service.cs`, `BrngCtrCryptoService.cs` (`OnRotated`, маркер uint), `BrngHmacPrngCryptoService.cs` (`OnReseeded`); сигнатуры совпадают с sa §2.1–2.4 |
| AC-2 (лимит HMAC 2³² на ключ, BRNG-NET-201) | PASS | Константа `BrngHmacCallLimit = 4294967296L` в `IManagedBrngHmacProvider.cs:18`; `InMemoryBrngHmacCallTracker` — атомарный `AddOrUpdate` по `key.Id`, process-wide singleton, исключение до операции; тесты `BrngHmacCallLimitTests` (6 тестов: декремент обоих методов, разделяемость лимита между провайдерами, новый Id = новый лимит, `ObjectDisposedException`) |
| AC-3 (запрет повторной пары (K,S), BRNG-NET-202) | PASS | `BrngCtrCryptoService.cs:54-62` — флаг по `(key.Id, seed.Id)`, `autoRotate` с внутренней синхропосылкой через `RandomNumberGenerator` (pinned-хранение в `SecureCryptoKey`); тесты `BrngCtrCryptoServiceTests` (BRNG-NET-202, autoRotate + событие, Reseed, смена пары) |
| AC-4 (секреты только как `ISecureCryptoKey`) | PASS | Ревью всех публичных интерфейсов `BelTCrypto.Net/Interfaces/`: параметров-ключей `byte[]`/`Span<byte>` нет; `Span<byte>` встречается только для data/mac/output/challenge — не секреты; реализации `internal sealed` |
| AC-5 (фабрики — единственная точка создания, интеграция) | PASS | `BrngManagedProviderFactory`/`OtpServiceFactory`/`BrngServiceFactory` — единственные конструкторные вызовы; все новые тесты работают через фабрики + `SecureCryptoKeyFactory`, без прямого создания реализаций |
| AC-6 (побитовый паритет с Core) | PASS | `ManagedBrngProvidersIntegrationTests` (6 тестов: CTR/HMAC-PRNG/HMAC, включая пустые ключи и пустой extraData), `OtpServicesIntegrationTests` (Hotp/Totp/Ocra паритет), `BrngHmacPrngCryptoServiceTests` (цепочка и Reseed против Core) — все `Is.EqualTo` к прямым вызовам Core |
| AC-7 (криптогигиена в памяти) | PASS | Размаскировка только в `stackalloc` + `ZeroMemory` в `finally` во всех провайдерах/сервисах (проверено по коду); стан PRNG-HMAC — pinned, обнуление в `Dispose`; тесты `SecureCryptoKeyMaskingTests` (pinned-массив не содержит открытого ключа, обнуление после Dispose, `ObjectDisposedException`); **добавлен QA-тест** `BrngHmacPrngCryptoServiceTests.Dispose_ZerosInternalStateBuffer` (закрывает недостающую проверку обнуления буфера сервиса, AC-7) |
| AC-8 (OTP-верификация: окна, replay, OCRA) | PASS | `OtpServicesIntegrationTests` (15 тестов): HOTP сдвиг счётчика в окне / отказ вне окна / replay / неверный пароль; TOTP окно [-s₋₁, s₁] / отказ вне / replay в окне / T0 > T; OCRA сервер-клиент совпадение / серверный счётчик / несовпадение / BRNG-NET-104. Сравнение паролей — `OtpPasswordComparer` (константное по времени), replay-кэши — bounded `SortedSet` с вытеснением |
| AC-9 (валидация, коды BRNG-NET-xxx, русские сообщения) | PASS | `BrngNetValidationTests` (16 тестов): BRNG-NET-105/106 во всех точках, форматные ошибки описателя OCRA как `ArgumentException`, различимость типов (`ArgumentException` vs `CryptographicException` BRNG-NET-201/202), русскоязычность сообщений и `paramName`, `ObjectDisposedException` после Dispose |
| AC-10 (регрессия, без изменений в Core, без новых зависимостей) | PASS | Полный прогон 491/491; `git status` — изменены только 3 файла Net (`ISecureCryptoKey`, `SecureCryptoKey`, csproj с `InternalsVisibleTo`), Core не затронут; пакетных ссылок в csproj не добавлено |

## 3. Проверка контрактов, безопасности и криптографии

- **Контракты sa:** все сигнатуры §2.1–2.5 совпадают с реализацией; коды BRNG-NET-101…106/201/202 различимы по типам; фабрики фиксируют единственную точку создания; Core-фабрики вызываются один раз на провайдер.
- **Криптография/безопасность:** слабые примитивы отсутствуют; ключевой материал не логируется (сообщения — только коды и `paramName`); `VerifyMac` не бросает при несовпадении и не утечёт по времени (длина сверяется раньше сравнения — допустимо по sa, результат `false`); конкурентность — `lock` вокруг состояния сервисов, атомарный лимит HMAC; переполнение счётчиков — модуль 2⁶⁴ без исключения, документировано в XML-doc.
- **Highload/брокеры:** не применимо (sa §3); горячий путь — `Span<T>`/`stackalloc` без аллокаций в куче (проверено по коду провайдеров).

## 4. Результаты прогона

- `dotnet build` — успешно, 0 ошибок, 0 предупреждений.
- `dotnet test` — **пройдено 491, не пройдено 0, пропущено 0**.
- Добавлен QA-тест: `BelTCrypto.Tests/BrngHmacPrngCryptoServiceTests.cs` → `Dispose_ZerosInternalStateBuffer` (1 тест, AC-7).

## 5. Найденные дефекты

Критических дефектов нет. Замечания (не блокеры):

1. **Low:** `BrngCtrCryptoService.Reseed` не проверяет длину новой пары ключа (`key.Length`) до записи пары — фактическая проверка выполнится в `GenerateCore` при следующей генерации (BRNG-NET-106). Поведение корректное, но отклонённый `Reseed` оставляет сервис в состоянии «пара записана, генерация невозможна до следующего Reseed».
2. **Low:** при флаге C и поданном caller'ом `counter` replay не детектируется (зафиксировано в dev-report и sa-замечании; поведение задокументировано в XML-doc сервиса).

Оба замечания задокументированы и не нарушают ни один AC — возврат в developer не требуется.
