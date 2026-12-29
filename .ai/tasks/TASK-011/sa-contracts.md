# TASK-011 — sa-contracts.md — Слой BelTCrypto.Net для СТБ 34.101.47-2017 (brng)

Источники истины: `concept.md` (решения 1–4), `ba-spec.md` (AC-1..AC-10, граничные случаи 1–12). Ядро `BelTCrypto.Core` (TASK-010) заморожено: все криптооперации выполняются только через Core-интерфейсы `IBrngCtr`, `IBrngHmacPrng`, `IBrngHmac`, `IOtpHotp`, `IOtpTotp`, `IOtpOcra` и Core-фабрики `BrngCtrFactory`, `BrngHmacFactory`, `BrngHmacPrngFactory`, `OtpHotpFactory`, `OtpTotpFactory`, `OtpOcraFactory`. Паттерны Net-слоя: `ISecureCryptoKey`, `ManagedBignProviderFactory`, `BelTEcbCryptoService`.

## 1. Системный контекст и интеграции

- Потребитель работает только через интерфейсы из `BelTCrypto.Net/Interfaces/` и фабрики из `BelTCrypto.Net/Factories/` (`BrngManagedProviderFactory`, `OtpServiceFactory` — имена фиксирует architect, контрактные сигнатуры — ниже).
- Прямое создание классов реализаций извне невозможно (классы реализаций `internal`, консистентно с `ManagedBelT*Provider`).
- Синхронизация между Core и Net: Net-обёртки вызывают Core-фабрики один раз при создании провайдера и хранят Core-интерфейс.
- Зависимости: только BCL, новых NuGet-пакетов нет.

## 2. Синхронные контракты API (интерфейсы Net-слоя)

Пространство имён: `BelTCrypto.Net.Interfaces`. Реализации — в `BelTCrypto.Net/Providers/` (PRNG-CTR, PRNG-HMAC, HMAC) и `BelTCrypto.Net/Services/` (OTP, PRNG-сервисы). Все интерфейсы наследуют `IDisposable`.

### 2.1 Провайдеры PRNG (stateless-обёртки над Core)

```csharp
public interface IManagedBrngCtrProvider : IDisposable
{
    // Ключ и синхропосылка — только в маскированном виде. Ограничения Core:
    // key — строго 32 байта; seed — строго 32 байта; extraData — пустой или ровно 32·n байт; n > 0;
    // output — ровно 32·n байт.
    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed,
                  ReadOnlySpan<byte> extraData, int n, Span<byte> output);
}

public interface IManagedBrngHmacPrngProvider : IDisposable
{
    // Ключ и синхропосылка произвольной длины (включая пустые), как в Core.
    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output);
}
```

Запрет повторного использования пары (K, S) в PRNG-CTR (AC-3, граничный случай 2) — обязанность **сервиса** (`BrngCtrCryptoService`, см. 2.4), а не stateless-провайдера: провайдер консистентен с Core и не ведёт состояния.

### 2.2 Провайдер HMAC (brng-hmac) с контрактным лимитом вызовов

```csharp
public interface IManagedBrngHmacProvider : IDisposable
{
    long RemainingCalls { get; }          // оставшийся лимит вызовов на данном ключе

    void ComputeMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, Span<byte> mac); // mac — 32 байта
    bool VerifyMac(ISecureCryptoKey key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac);
}
```

**Контрактный лимит HMAC (решение sa, временное соглашение до профильного стандарта):** `2^32 = 4 294 967 296` вызовов `ComputeMac`/`VerifyMac` суммарно на один экземпляр `SecureCryptoKey`. Значение объявляется как `public const long BrngHmacCallLimit = 4294967296L` в контрактном интерфейсе/классе (фиксирует architect) и дублируется в XML-doc.

Правила лимита:
- Лимит ведётся **на экземпляр провайдера, привязанный к `Id` ключа** (`ISecureCryptoKey.Id`). Создание нового провайдера фабрикой на том же `ISecureCryptoKey` (тот же `Id`) лимит не сбрасывает — состояние учёта хранится во внешнем отслеживателе по `key.Id` (решение sa по граничному случаю 3 ba-spec; реализация — за architect, паттерн аналогичен `IKeyQuotaTracker`, но без `BelTEncryptionMode`). Если вызывающий код создаёт **новый** `SecureCryptoKey` (новый `Id`) на том же ключевом материале — это новый ключевой контекст с полным лимитом; ответственность за неповторное использование ключа остаётся на вызывающем коде (документируется в XML-doc).
- Каждый вызов `ComputeMac`/`VerifyMac` декрементирует лимит до выполнения операции. При `RemainingCalls == 0` выбрасывается `CryptographicException` с кодом `BRNG-NET-201` (см. раздел 6); операция не выполняется.
- `VerifyMac` никогда не бросает исключение при несовпадении имитовставок: возвращает `false`; сравнение — константное время (через Core `IBrngHmac.VerifyMac`).
- Длина ключа: 0…257 байт включительно (предобработка `h(K)` для ключей длиннее 64 байт выполняется в Core).

### 2.3 Сервисы одноразовых паролей (HOTP / TOTP / OCRA)

Разделяются две операционные роли (допущение sa по открытому вопросу 3 ba-spec, согласовано с паттерном сервисов Net-слоя):

- **Генерация (клиентская сторона)** — stateless-методы на `ISecureCryptoKey`, без изменения состояния сервиса.
- **Верификация (серверная сторона)** — stateful: сервис хранит текущий счётчик/последнее принятое временное окно и кэш принятых паролей для защиты от replay. Состояние ведётся **внутри сервиса**; вызывающий код не передаёт счётчик на верификацию.

```csharp
public interface IOtpHotpService : IDisposable
{
    string Generate(ISecureCryptoKey key, ulong counter, int digits);          // digits ∈ {6,7,8}

    // Серверная верификация: password — строка из digits цифр (допускаются ведущие нули).
    // Сервис хранит внутренний счётчик (начальное значение — конструктор/фабрика).
    // Окно синхронизации: s следующих значений счётчика, s ≥ 0.
    bool Verify(ISecureCryptoKey key, string password, int syncWindow);
}

public interface IOtpTotpService : IDisposable
{
    string Generate(ISecureCryptoKey key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits);

    // Окно допуска: [-pastSteps, futureSteps] шагов Ts вокруг T = floor((tUnix - T0)/Ts).
    bool Verify(ISecureCryptoKey key, string password, ulong tUnix, ulong t0, uint timeStepSeconds,
                int pastSteps, int futureSteps);
}

public interface IOtpOcraService : IDisposable
{
    string Generate(ISecureCryptoKey key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);

    // Серверная верификация: генерация на тех же входах + константное сравнение строк.
    // При наличии флага C счётчик сервиса сдвигается на принятое значение;
    // replay — повторное принятие того же пароля на том же значении счётчика/временной отметки.
    bool Verify(ISecureCryptoKey key, in OcraDescriptor descriptor, string password, ReadOnlySpan<byte> challenge,
        ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
        ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);
}
```

Правила верификации (из ba-spec, сценарии 5–7 и граничные случаи 1, 8, 9):
- **HOTP:** сервис хранит счётчик `C_server` (uint64, модуль 2⁶⁴ — переполнение определено как переход в 0, без исключения; документируется в XML-doc). Проверка ведётся для значений `C_server+1 … C_server+s` в пределах модулю 2⁶⁴. При совпадении `C_server` перемещается на принятое значение; иначе не меняется, возвращается `false`. Повторное предъявление принятого пароля (значение ≤ `C_server` после сдвига) отклоняется — `false`.
- **TOTP:** сервис хранит множество принятых отметок `T` (в пределах окна) для защиты от replay; повторное предъявление пароля в рамках того же принятого окна `T` отклоняется. Окно: `pastSteps ≥ 0`, `futureSteps ≥ 0`; принимаются `T_current − pastSteps … T_current + futureSteps`. При `t0 > tUnix` (нарушение `T0 ≤ T`) — `ArgumentException` (`BRNG-NET-103`). Проверка не изменяет внутреннее состояние, если ни одно окно не подошло.
- **OCRA:** `Verify` выполняет генерацию на тех же входах и сравнивает строки константным временем. Ошибки несоответствия флагов описателя фактическим входам (граничный случай 5) — на стороне Core/валидации Net-слоя через `ArgumentException` (`BRNG-NET-104`). При флаге C счётчик сервиса ведётся как у HOTP; replay отклоняется.
- Ключи OTP: непустые октетные строки (пустой — `ArgumentException`, `BRNG-NET-105`).

### 2.4 Сервисы PRNG с ротацией/reseeding (стиль `BelTEcbCryptoService`)

```csharp
public sealed class BrngCtrCryptoService : IDisposable   // реализация internal-доступна, создание через фабрику
{
    public event Action<uint>? OnRotated;   // маркер ротации (uint), сохраняется вызывающим кодом рядом с выходом

    // extraData: пустой (Xᵢ = 0³²) или ровно 32·n байт; output — ровно 32·n байт; n > 0.
    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed,
                  ReadOnlySpan<byte> extraData, int n, Span<byte> output, bool autoRotate = true);
    void Reseed(ISecureCryptoKey newSeed);  // внешний reseeding: новая синхропосылка, инкремент маркера ротации
}

public sealed class BrngHmacPrngCryptoService : IDisposable
{
    public event Action<uint>? OnReseeded;

    void Generate(ISecureCryptoKey key, ISecureCryptoKey seed, int n, Span<byte> output);
    void Reseed(ISecureCryptoKey newSeed);  // обновление состояния, событие с маркером
}
```

Правила:
- **AC-3 / запрет повторного использования (K, S):** сервис хранит признак «пара использована» для текущей пары (K, S). Повторный вызов `Generate` без предшествующего `Reseed`/ротации выбрасывает `CryptographicException` (`BRNG-NET-202`). После `Reseed` генерация снова доступна. Реализация — через `ISecureCryptoKey.Id` пары + флаг состояния (детали за architect).
- Автоматическая ротация: параметр `autoRotate = true` разрешает сервису выполнить reseeding при обращении к использованной паре (с генерацией нового маркера и событием) вместо исключения; при `autoRotate = false` — исключение.
- Маркер ротации: `uint`, монотонно инкрементируется сервисом, доставляется через `OnRotated`/`OnReseeded` (стиль `OnKeyRotated` в `BelTEcbCryptoService`).
- Сервис PRNG-HMAC ведёт внутреннее состояние генерации между вызовами (`state = HMAC-цепочка`); `Reseed(newSeed)` обновляет состояние новой синхропосылкой.

### 2.5 Фабрики (единственная точка создания)

```csharp
public static class BrngManagedProviderFactory
{
    public static IManagedBrngCtrProvider CreateCtrProvider();
    public static IManagedBrngHmacPrngProvider CreateHmacPrngProvider();
    public static IManagedBrngHmacProvider CreateHmacProvider();  // лимит 2^32 на ключ (см. 2.2)
}

public static class OtpServiceFactory
{
    public static IOtpHotpService CreateHotpService(ulong initialCounter = 0);
    public static IOtpTotpService CreateTotpService();
    public static IOtpOcraService CreateOcraService(ulong initialCounter = 0);
}

public static class BrngServiceFactory
{
    public static BrngCtrCryptoService CreateCtrService();
    public static BrngHmacPrngCryptoService CreateHmacPrngService();
}
```

Имена классов фабрик фиксирует architect (консистентно с `ManagedBignProviderFactory`); контрактные сигнатуры методов — как выше. Создание ключей — существующая `SecureCryptoKeyFactory` (без изменений).

## 3. Асинхронные контракты и брокеры сообщений

Не применимо: библиотека без сетевого API и брокеров. События `OnRotated`/`OnReseeded` — синхронные in-process делегаты (`Action<uint>`).

## 4. Криптографические и security-контракты

- **Алгоритмы:** brng-ctr-hbelt (п. 6.2), brng-hmac-hbelt (п. 6.3), hmac-hbelt (п. 6.1), otp-hotp/otp-totp/otp-ocra (Приложение А) — только через Core TASK-010.
- **Хранение секретов (AC-4, AC-7):** `K` и `S` принимаются только как `ISecureCryptoKey`; в публичных API Net-слоя нет параметров `byte[]`/`Span<byte>` для секретных ключей. XOR-маска в pinned-массивах — реализация `SecureCryptoKey` (существующая).
- **Размаскировка:** только через `ISecureCryptoKey.UseKey`/`UnmaskInto` во временные буферы (`stackalloc`), обязательное `CryptographicOperations.ZeroMemory` в `finally`; то же для производных секретов (состояние PRNG, промежуточные имитовставки).
- **Константное время:** `VerifyMac` (HMAC) и `Verify` (OCRA) — сравнение в константное время (`CryptographicOperations.FixedTimeEquals` либо Core-реализация).
- **Лимит HMAC:** 2³² вызовов на ключ (см. 2.2); при исчерпании — `CryptographicException`, ключевой контекст блокируется необратимо до создания нового `ISecureCryptoKey`.
- **Квоты belt:** формальный `IKeyQuotaTracker` не применяется (исключение согласовано в concept.md п. 2).

## 5. Логическая модель данных

Нет персистентного хранилища; состояние в памяти сервисов/провайдеров:

| Состояние | Владелец | Тип | Правила |
|---|---|---|---|
| Маркер ротации (uint) | `BrngCtrCryptoService`, `BrngHmacPrngCryptoService` | монотонный счётчик | инкремент на `Reseed`/ротацию, доставка через событие |
| Признак использования пары (K, S) | `BrngCtrCryptoService` | флаг (на основе `Id` ключей) | запрет повторного `Generate` до `Reseed` |
| Состояние PRNG-HMAC | `BrngHmacPrngCryptoService` | внутренний HMAC-стан (32 байта, pinned) | обновляется каждым `Generate`/`Reseed`, обнуляется при `Dispose` |
| Лимит HMAC по ключу | отслеживатель по `ISecureCryptoKey.Id` | `long`, атомарный декремент | инициализация 2³² на новый `Id` |
| Счётчик сервера HOTP/OCRA | `IOtpHotpService`, `IOtpOcraService` | `ulong` (mod 2⁶⁴) | сдвиг на принятое значение окна |
| Принятые окна TOTP / принятые значения счётчика | `IOtpTotpService`, replay-кэш сервисов OTP | множество отметок `T` / `C` в пределах окна | защита от replay; очистка устаревших — за implementer (bounded set) |

Многопоточность (решение sa по открытому вопросу 2 ba-spec): **конкурентные вызовы одного сервиса/провайдера безопасно сериализуются** (lock вокруг состояния; детали за architect/developer, консистентно с атомарностью `InMemoryQuotaTracker`). Исключения не бросаются, состояние счётчиков/ротации не повреждается. Потокобезопасность — на уровне отдельного экземпляра; разные экземпляры сервисов не синхронизируются.

## 6. Обработка ошибок и граничные случаи

Типы ошибок: `ArgumentException` (валидация входов), `CryptographicException` (криптографические блокировки: лимит HMAC, повторная пара (K,S)), `ObjectDisposedException` (вызов после `Dispose`), `ArgumentNullException` (null-ключ/описатель). Все сообщения — русские. Каждое `ArgumentException` несёт `paramName`.

### Коды ошибок BRNG-NET-xxx (для документации, тестов и трассируемости; в сообщения исключений включаются в скобках)

| Код | Тип | Условие |
|---|---|---|
| BRNG-NET-101 | ArgumentException | Нарушение формата описателя OCRA (разбор строки D) |
| BRNG-NET-102 | ArgumentException | Параметры описателя OCRA вне допустимых границ (d ∉ {4..9}, q ∉ [4..64], алфавит ∉ {A,N,H}, s ∉ [1..512], шаг времени вне диапазона) |
| BRNG-NET-103 | ArgumentException | Нарушение `T0 ≤ T` (TOTP) |
| BRNG-NET-104 | ArgumentException | Несоответствие флагов описателя OCRA фактическим входам (лишний/отсутствующий C, P, S, T; неверная длина challenge/sessionId; символы вне алфавита) |
| BRNG-NET-105 | ArgumentException | Пустой ключ OTP |
| BRNG-NET-106 | ArgumentException | Длина ключа/seed вне допустимого диапазона (PRNG-CTR: не 32 байта; HMAC/PRNG-HMAC: > 257 байт; extraData не кратен 32; n ≤ 0; output нулевой длины; окна/шаги < 0) |
| BRNG-NET-201 | CryptographicException | Исчерпан контрактный лимит вызовов HMAC на ключ (2³²) |
| BRNG-NET-202 | CryptographicException | Повторная генерация PRNG-CTR на неизменённой паре (K, S) |

Различимость (AC-9): форматные ошибки описателя OCRA (`BRNG-NET-101/102/104`) — всегда `ArgumentException`; лимит HMAC (`BRNG-NET-201`) — всегда `CryptographicException`; типы не пересекаются, коды различимы.

Прочие граничные случаи (сводно, из ba-spec, закрытые контрактами выше): переполнение счётчика HOTP/OCRA — модуль 2⁶⁴ без исключения (BRNG-NET не присваивается, документируется в XML-doc); `extraData` пустой → `Xᵢ = 0³²`; пустые K/S PRNG-HMAC — допустимы; ключ HMAC длиннее 64 байт — предобработка в Core; replay HOTP/TOTP/OCRA — возврат `false`; окно не подошло — `false`, состояние не меняется; `Dispose` — обнуление всех буферов, далее `ObjectDisposedException`.

## 7. Матрица трассируемости

| AC | Контракты / правила |
|---|---|
| AC-1 | §2.1 (провайдеры PRNG-CTR/PRNG-HMAC), §2.2 (HMAC), §2.3 (HOTP/TOTP/OCRA), §2.4 (`OnRotated`/`OnReseeded`, reseeding) |
| AC-2 | §2.2 — лимит 2³² вызовов на `ISecureCryptoKey.Id`, `RemainingCalls`, ошибка BRNG-NET-201 |
| AC-3 | §2.4 — флаг использования пары (K, S), `Reseed`, `autoRotate`, ошибка BRNG-NET-202 |
| AC-4 | §4 — только `ISecureCryptoKey` во всех публичных API; нет `byte[]`-ключей |
| AC-5 | §2.5 — фабрики `BrngManagedProviderFactory`, `OtpServiceFactory`, `BrngServiceFactory`; создание ключей через `SecureCryptoKeyFactory` |
| AC-6 | §1 — вызовы только через Core-интерфейсы/Core-фабрики; побитовый паритет проверяется интеграционными тестами |
| AC-7 | §4 — размаскировка в stackalloc + `ZeroMemory`; §6 — `Dispose`-семантика; тест на маскирование pinned-массива |
| AC-8 | §2.3 — окна HOTP/TOTP, replay-кэш, односторонний OCRA; §5 — состояние сервисов |
| AC-9 | §6 — коды BRNG-NET-101…106 (`ArgumentException`, русские сообщения), BRNG-NET-201/202 (`CryptographicException`) |
| AC-10 | §1 — без изменений в Core, без новых зависимостей; регрессионный прогон `dotnet build`/`dotnet test` |

## 8. Блокеры / Неоднозначности

Блокеров нет. Зафиксированные sa решения по открытым вопросам ba-spec:
1. Лимит HMAC = **2³² вызовов на экземпляр `ISecureCryptoKey`** (привязка к `Id` ключа, не к экземпляру провайдера).
2. Конкурентные вызовы — **безопасная сериализация** (без исключений).
3. Состояние счётчиков HOTP/TOTP и replay-кэш — **внутри сервисов** (server-side verify stateful; генерация stateless).
