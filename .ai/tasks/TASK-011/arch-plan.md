# TASK-011 — arch-plan.md — Слой BelTCrypto.Net для СТБ 34.101.47-2017 (brng)

Источники истины: `sa-contracts.md` (§1–§8), `ba-spec.md` (AC-1..AC-10). Настоящий план — только архитектурные решения и декомпозиция; контракты не повторяются. Ссылки вида «sa §2.2».

## 1. Архитектура и границы компонентов

Направление зависимостей: `Tests → Net (Interfaces/Factories) → Net (internal Providers/Services) → Core (Interfaces + Factories)`. Изменений в `BelTCrypto.Core` нет (AC-10).

### 1.1 Расширение `ISecureCryptoKey` — решённый конфликт (важно)

Конфликт: `SecureCryptoKey` жёстко требует 32 байта (исключение в конструкторе), а `ISecureCryptoKey` не exposing длину. brng требует ключи переменной длины (HMAC/PRNG-HMAC 0…257, OTP непустые; sa §2.2, §2.3). Решение (архитектурное, в рамках Net-слоя):

- В `BelTCrypto.Net/Interfaces/ISecureCryptoKey.cs` добавить свойство `int Length { get; }` (длина ключевого материала в байтах).
- В `BelTCrypto.Net/SecureCryptoKey.cs` снять проверку «ровно 32 байта» из конструктора; валидация длины переносится в провайдеры/сервисы (согласно sa §6, коды BRNG-NET-106/105). Регрессии нет: belt-провайдеры и `UnmaskInto` используют фактическую длину (`_maskedKey.Length`), а существующие тесты создают только 32-байтные ключи. XML-doc обновить: класс становится универсальным хранилищем октетной строки под XOR-маской.
- `SecureCryptoKeyFactory.Create` — сигнатура без изменений (sa §2.5).

Это единственная точка изменения существующего кода Net-слоя; всё остальное — новые файлы.

### 1.2 Новые интерфейсы (`BelTCrypto.Net/Interfaces/`, namespace `BelTCrypto.Net.Interfaces`)

Точные сигнатуры — sa §2.1–§2.4:

- `IManagedBrngCtrProvider.cs`, `IManagedBrngHmacPrngProvider.cs` — stateless-обёртки PRNG (sa §2.1).
- `IManagedBrngHmacProvider.cs` — HMAC с лимитом; сюда же объявить `public const long BrngHmacCallLimit = 4294967296L` (sa §2.2 фиксирует константу в контрактном интерфейсе; дублируется в XML-doc).
- `IOtpHotpService.cs`, `IOtpTotpService.cs`, `IOtpOcraService.cs` — сервисы OTP (sa §2.3). `OcraDescriptor` берётся из Core (`BelTCrypto.Core`), дублировать не нужно.

Все интерфейсы — `IDisposable` (sa §2).

### 1.3 Провайдеры (`BelTCrypto.Net/Providers/`, классы `internal sealed`)

- `ManagedBrngCtrProvider.cs` — держит `IBrngCtr` (Core). Валидация: key.Length == 32, seed.Length == 32, extraData пустой или 32·n, n > 0, output 32·n (иначе `ArgumentException`, код BRNG-NET-106). Размаскировка обоих ключей в `stackalloc`-буферы (32 байта — фиксировано после валидации), `ZeroMemory` в `finally`. State по определению не ведёт (sa §2.1).
- `ManagedBrngHmacPrngProvider.cs` — держит `IBrngHmacPrng`. Ключи переменной длины: `stackalloc` нельзя с переменной длиной > ограничения — длина ≤ 257, поэтому `stackalloc byte[257]` фиксированного размера и срез `rawKey = buf.Slice(0, key.Length)` (стиль low-allocation сохраняется, куча не используется). `ZeroMemory` в `finally`.
- `ManagedBrngHmacProvider.cs` — держит `IBrngHmac` + счётчик вызовов (см. §4). `ComputeMac`/`VerifyMac`: атомарный захват лимита до операции; `mac` строго 32 байта; `VerifyMac` не бросает при несовпадении — результат Core.

### 1.4 Сервисы (`BelTCrypto.Net/Services/`, `public sealed` классы, создание через фабрики; контрактные типы сервисов PRNG — классы по sa §2.4)

- `OtpHotpService.cs` / `OtpTotpService.cs` / `OtpOcraService.cs` — stateless-генерация через Core (`IOtpHotp`/`IOtpTotp`/`IOtpOcra`); stateful-верификация: внутренний счётчик `ulong` (модуль 2⁶⁴, переполнение — переход в 0, документируется), replay-кэш (bounded `HashSet<ulong>` с очисткой устаревших значений; для TOTP — множество принятых отметок T, ограниченное окном). Пароль для сравнения — строка; сравнение строк константного времени по длине + `CryptographicOperations.FixedTimeEquals` над UTF-8/ASCII-байтами (генерация Core даёт десятичные цифры, сравнение побайтовое по `string.Length`-guard). Все правила окон/сдвигов — строго по sa §2.3 и ba-граничным случаям 1, 8, 9.
- `BrngCtrCryptoService.cs` (sa §2.4): флаг использования пары (K, S) на основе `(key.Id, seed.Id)` текущей пары + булево `_pairConsumed`; повторный `Generate` без `Reseed` → `CryptographicException` (BRNG-NET-202), при `autoRotate: true` — сервис генерирует новую синхропосылку самостоятельно (маркер ротации инкрементируется, событие `OnRotated`). Новый seed генерируется через `RandomNumberGenerator.Fill` во внутренний pinned-буфер 32 байта (материал синхропосылки — не секрет уровня ключа, но хранится маскированным: см. §4).
- `BrngHmacPrngCryptoService.cs` (sa §2.4): внутреннее состояние генерации (HMAC-стан 32 байта) в pinned-массиве; `Generate` на каждом вызове сохраняет последний блок ПСЧ как новое состояние (цепочка по п. 6.3 стандарта — состояние `K' ‖ r`, детали реализации по Core `IBrngHmacPrng`, Net-слой хранит только производный 32-байтный стан); `Reseed(newSeed)` обновляет состояние, событие `OnReseeded` с инкрементированным маркером. Состояние обнуляется в `Dispose`.

Все сервисы/провайдеры: `lock` вокруг изменения состояния (sa-решение по конкурентности №2 — безопасная сериализация), `ObjectDisposedException` после `Dispose` (ba граничный случай 10).

### 1.5 Фабрики (`BelTCrypto.Net/Factories/`, статические, методы `Create*`)

Имена — фиксирует architect, консистентно с `ManagedBignProviderFactory`:

- `BrngManagedProviderFactory.cs`: `CreateCtrProvider()`, `CreateHmacPrngProvider()`, `CreateHmacProvider()` (сигнатуры — sa §2.5). Фабрика вызывает Core-фабрики `BrngCtrFactory.Create()` / `BrngHmacPrngFactory.Create()` / `BrngHmacFactory.Create()` один раз на провайдер (sa §1).
- `OtpServiceFactory.cs`: `CreateHotpService(ulong initialCounter = 0)`, `CreateTotpService()`, `CreateOcraService(ulong initialCounter = 0)`.
- `BrngServiceFactory.cs`: `CreateCtrService()`, `CreateHmacPrngService()` — собирает сервисы из провайдеров Core.

## 2. Хранилище данных и миграции EF Core

Не применимо: библиотека без персистентного хранилища. Состояние в памяти — см. §4 и sa §5.

## 3. Highload, конкурентность и брокеры

Не применимо (sa §3). Синхронные in-process события `Action<uint>`; сериализация конкурентных вызовов — `lock` вокруг мутабельного состояния сервисов (счётчики OTP, флаг пары, состояние PRNG-HMAC, маркеры ротации). Атомарный лимит HMAC — `ConcurrentDictionary<Guid, long>` + `Interlocked`-стиль учёта (аналог `InMemoryQuotaTracker`), см. §4.

## 4. Криптография и управление секретами

- Только Core-интерфейсы (sa §1, AC-6); новых примитивов нет.
- Все секретные входы — только `ISecureCryptoKey` (AC-4); размаскировка — `UnmaskInto` в `stackalloc` + `CryptographicOperations.ZeroMemory` в `finally` (AC-7), включая производные величины (состояние PRNG-HMAC, промежуточные буферы).
- **Лимит HMAC (sa §2.2):** новый internal-класс `InMemoryBrngHmacCallTracker` в `BelTCrypto.Net/` (файл `InMemoryBrngHmacCallTracker.cs`), API аналогичен `InMemoryQuotaTracker`: `long GetRemainingCalls(Guid keyId)`, `void EnsureCallAndIncrement(Guid keyId)` — атомарный инкремент через `ConcurrentDictionary<Guid, long>` (`AddOrUpdate`), при превышении `BrngHmacCallLimit` → `CryptographicException` (BRNG-NET-201). Экземпляр — **process-wide singleton** (static-поле внутри `ManagedBrngHmacProvider` или отдельный internal static-хранитель), чтобы создание нового провайдера на том же `key.Id` лимит не сбрасывал (sa §2.2, граничный случай 3). Новый `SecureCryptoKey` с новым `Id` — новый контекст с полным лимитом (документируется в XML-doc).
- Состояние `BrngHmacPrngCryptoService` (32-байтный стан) и генерируемая сервисом синхропосылка ротации — pinned-массивы (`GC.AllocateArray<byte>(32, pinned: true)`), обнуление в `Dispose` (ba граничный случай 10, sa §5).
- Replay-кэши OTP — bounded-множества в куче, но содержат только `ulong`-метки (не секреты).
- Ключевой материал никогда не логируется; сообщения исключений содержат только коды BRNG-NET-xxx и `paramName`.

## 5. Потоки реализации (с изоляцией файлов)

Пайплайн: **WS1 → (WS2 ∥ WS3) → WS4 → WS5** (параллельность WS2/WS3 допустима одним developer-агентом с изолированными файлами или двумя worktree-потоками; пересечений файлов нет).

- **WS1 — Контракты и ключ (базовый).** `Interfaces/ISecureCryptoKey.cs` (+`Length`), `SecureCryptoKey.cs` (снять 32-байтное ограничение, обновить XML-doc). Зависимости: нет.
- **WS2 — Провайдеры.** `Interfaces/IManagedBrngCtrProvider.cs`, `Interfaces/IManagedBrngHmacPrngProvider.cs`, `Interfaces/IManagedBrngHmacProvider.cs` (+константа лимита), `Providers/ManagedBrngCtrProvider.cs`, `Providers/ManagedBrngHmacPrngProvider.cs`, `Providers/ManagedBrngHmacProvider.cs`, `InMemoryBrngHmacCallTracker.cs`. Зависит от WS1.
- **WS3 — Сервисы.** `Interfaces/IOtpHotpService.cs`, `Interfaces/IOtpTotpService.cs`, `Interfaces/IOtpOcraService.cs`, `Services/OtpHotpService.cs`, `Services/OtpTotpService.cs`, `Services/OtpOcraService.cs`, `Services/BrngCtrCryptoService.cs`, `Services/BrngHmacPrngCryptoService.cs`. Зависит от WS1 (использует Core-фабрики напрямую; от WS2 не зависит — сервисы PRNG вызывают Core-интерфейсы самостоятельно).
- **WS4 — Фабрики.** `Factories/BrngManagedProviderFactory.cs`, `Factories/OtpServiceFactory.cs`, `Factories/BrngServiceFactory.cs`. Зависит от WS2, WS3.
- **WS5 — Тесты.** Новые файлы в `BelTCrypto.Tests/`: `ManagedBrngProvidersIntegrationTests.cs` (паритет с Core, AC-6; PRNG-CTR/HMAC/HMAC-MAC), `BrngHmacCallLimitTests.cs` (AC-2, BRNG-NET-201, сброс/не-сброс на новом Id), `OtpServicesIntegrationTests.cs` (AC-8: окна HOTP/TOTP, replay, OCRA односторонний), `BrngCtrCryptoServiceTests.cs` (AC-3, BRNG-NET-202, autoRotate, OnRotated), `BrngHmacPrngCryptoServiceTests.cs` (Reseed/OnReseeded), `SecureCryptoKeyMaskingTests.cs` (AC-7: pinned-массив не содержит открытого ключа; Dispose-обнуление; `ObjectDisposedException`), `BrngNetValidationTests.cs` (AC-9: коды BRNG-NET-101…106/201/202, русские сообщения, `paramName`). Зависит от WS1–WS4. Новых NuGet-зависимостей нет (AC-10).

## 6. План верификации и отката

- `dotnet build` — решение собирается без ошибок/warnings-as-errors (net10.0).
- Полный `dotnet test` — все существующие тесты (431+) зелёные плюс новые (AC-10).
- Побитовый паритет Net↔Core на фиксированных входах (интеграционные тесты, AC-6).
- Проверка криптогигиены: тест сканирования pinned-массива маскированного ключа на отсутствие открытого значения (AC-7).
- Откат: все изменения — новые файлы в `BelTCrypto.Net`/`BelTCrypto.Tests` плюс два точечных правки (`ISecureCryptoKey`, `SecureCryptoKey`); откат — `git checkout` затронутых файлов, бесконфликтен.

## 7. Допущения

1. Расширение `ISecureCryptoKey` свойством `Length` и снятие 32-байтного ограничения `SecureCryptoKey` — необходимое отклонение от буквы sa §2.5 («SecureCryptoKeyFactory без изменений» относится к сигнатуре фабрики, которая сохраняется), диктуемое переменной длиной ключей brng; согласуется с AC-4.
2. Имя `InMemoryBrngHmacCallTracker` фиксирует architect (в sa именовано паттерном, не именем).
3. Сервисы PRNG (`BrngCtrCryptoService`, `BrngHmacPrngCryptoService`) — публичные sealed-классы (как `BelTEcbCryptoService`), создание только через `BrngServiceFactory`; интерфейсы для них не вводятся (YAGNI, sa §2.4 задаёт классы).
