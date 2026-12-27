# TASK-010 — arch-plan.md — СТБ 34.101.47-2017 (brng): архитектурный план

Ссылки: `sa-contracts.md` (контракты, разд. 2, 4, 6), `ba-spec.md` (AC-1…AC-10). Конфликтов с решением не выявлено.

## 1. Архитектура и границы компонентов

- Всё размещается в существующем проекте `BelTCrypto.Core` (`BelTCrypto.Core.csproj`, net10.0, без новых зависимостей). Изменений `.csproj` не требуется.
- Паттерны — существующие проектные: публичные интерфейсы в `Interfaces/`, реализации `internal sealed` в корне Core (файл = класс), создание только через статические фабрики `Factories/*Factory.Create`, русскоязычные XML-doc со ссылками на пункты стандарта, валидация — явные `ArgumentException`.
- Зависимость на хэш: только через `IBelTHash` (инъекция через конструктор, как `BelTHash(IBelTCompress)`). Фабрики собирают граф вручную: `new BrngHmac(new BelTHash(new BelTCompressor(new BelTBlock())))` — DI-контейнера в решении нет.
- Важное ограничение: `BelTHash.ComputeHash` — one-shot над одним `ReadOnlySpan<byte>`. HMAC и все внутренние вычисления собирают вход хэша в одном непрерывном буфере перед вызовом (ArrayPool для данных произвольной длины, `stackalloc` для ≤ ~2 КБ). Отдельный инкрементальный хэш не вводится (YAGNI).
- Направление зависимостей: `Interfaces` ← реализации ← фабрики; OTP-модули зависят от `IBrngHmac` (не от реализации напрямую — кроме фабрик).

## 2. Хранилище данных и миграции

Не применимо — stateless-библиотека, состояния и БД нет.

## 3. Highload, конкурентность и брокеры

Не применимо — синхронные примитивы без разделяемого состояния; реализации thread-safe по неизменяемости (все локальные буферы на вызов).

## 4. Криптография и управление секретами

- Ключ на входе копируется во внутренний временный буфер; все секретные промежуточные буферы (r, t, Y, развёрнутый ключ HMAC) — `stackalloc` либо `GC.AllocateArray(pinned: true)` + обязательный `CryptographicOperations.ZeroMemory` в `finally`.
- Возврат секрета наружу только через заполнение выходного `Span<byte>`, переданного вызывающим; копий в статическом/полевом состоянии нет (stateless).
- Внутренний константный IPAD/OPAD (0x36/0x5C × 32) — публичная константа стандарта, не секрет.
- `VerifyMac` — `CryptographicOperations.FixedTimeEquals`.

## 5. Потоки реализации (изоляция файлов)

Три потока, файловые множества не пересекаются. Потоки B и C зависят от потока A только на уровне компиляции интерфейсов — поэтому **A идёт первым либо параллельно, но B стартует после появления `IBrngHmac.cs`**. Практический порядок: A → (B ∥ C).

### Поток A — ядро PRNG + HMAC
- `BelTCrypto.Core/Interfaces/IBrngHmac.cs`, `IBrngCtr.cs`, `IBrngHmacPrng.cs`
- `BelTCrypto.Core/BrngHmac.cs`, `BrngCtr.cs`, `BrngHmacPrng.cs`
- `BelTCrypto.Core/Factories/BrngHmacFactory.cs`, `BrngCtrFactory.cs`, `BrngHmacPrngFactory.cs`
- `BelTCrypto.Tests/BrngHmacTests.cs`, `BrngCtrTests.cs`, `BrngHmacPrngTests.cs` (векторы из `docs/brng/spec/93Test.tex`, таблицы HMAC, PRNG-CTR1, PRNG-HMAC)
- Детали: `BrngHmac` — свёртка ключа при |K|>256 через `IBelTHash`; IPAD/OPAD через `stackalloc byte[32]` и XOR; сборка `(t⊕ipad)∥X` в pooled-буфер. `BrngCtr` — `s`/`r` в `stackalloc byte[32]`, приращение s — little-endian 256-бит инкремент (`BinaryPrimitives`/ручной перенос, LE как в bee2: `brngCTR` держит s как 32-битные слова LE), r⊕=Yᵢ. Пошаговость: одноразовый `Generate` — единственный API; эквивалентность «пошагово=одноразово» проверяется тестом через сравнение с Bee2-стилем потоковых вызовов (AC-9) путём генерации блоками.

### Поток B — OTP (зависит от A: `IBrngHmac`)
- `BelTCrypto.Core/Interfaces/IOtpHotp.cs`, `IOtpTotp.cs`, `IOtpOcra.cs`
- `BelTCrypto.Core/OtpHotp.cs`, `OtpTotp.cs`, `OtpOcra.cs`, `OcraDescriptor.cs`
- `BelTCrypto.Core/Factories/OtpHotpFactory.cs`, `OtpTotpFactory.cs`, `OtpOcraFactory.cs`
- `BelTCrypto.Tests/OtpHotpTests.cs`, `OtpTotpTests.cs`, `OtpOcraTests.cs`, `OcraDescriptorTests.cs` (векторы таблиц HOTP, TOTP, OCRA — значения R по Поправке `99Errata.tex`: 85199085, 89873725, 21318915)
- Детали: общий внутренний helper `OtpDt` (в `OtpHotp` или отдельном internal-статическом классе `OtpTruncation.cs` — файл потока B) для otp-dt; BE64-запись счётчиков (`BinaryPrimitives.WriteUInt64BigEndian`); буфер OCRA X ≤ ~1,3 КБ — `stackalloc` с очисткой. `OcraDescriptor.Create(string)` — парсинг и полная валидация формата (раздел sa-контрактов 2.5), immutable-record-like struct/class с get-only свойствами.

### Поток C — ASN.1 OID-кодек (независим)
- `BelTCrypto.Core/Interfaces/IBrngOidCodec.cs`
- `BelTCrypto.Core/BrngAlgorithmId.cs`, `BrngOidCodec.cs`
- `BelTCrypto.Core/Factories/BrngOidFactory.cs`
- `BelTCrypto.Tests/BrngOidCodecTests.cs`, `BrngAlgorithmIdTests.cs` (13 OID из `docs/brng/spec/brng-module-v2.asn`, каноничность DER, двусторонность)
- Детали: копировать проверенный подход `BignDerReader`/`BignDerWriter`/`BignOidCodec` (base-128, правило первых двух компонентов 1.2 → 42, минимальные формы длины). `BrngOidCodec` может внутренне использовать существующий `BignOidCodec` (internal, тот же assembly) для DER-примитива — сокращает дублирование.

## 6. План верификации и отката

- `dotnet build` — 0 ошибок, 0 предупреждений.
- `dotnet test` — все существующие 180 + новые тесты зелёные; новые эталонные тесты сравниваются побайтово с векторами Приложения Б.
- Откат: удаление файлов потоков A/B/C и тестов; публичные API проекта не затрагиваются (только добавления), откат не затрагивает belt/bign-модули. Перед стартом разработки — `git status`/чистое дерево.

## Риски

- Инкремент s в PRNG-CTR — 256-битный LE-инкремент; переполнение (переход через 2²⁵⁶) — тест граничного случая (AC-граничные).
- Двойное хэширование в HMAC (шаги 2–3 перезаписывают Y) — реализовать буквально по тексту; контроль — векторы Приложения Б.
