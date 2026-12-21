# TASK-008 — Архитектурный план интеграции bign

## 1. Архитектура и границы компонентов

### Затрагиваемые проекты

- `BelTCrypto.Core/BelTCrypto.Core.csproj` — публичные ASN.1-модели и интерфейсы, внутренние DER-кодеки. Проект ни от чего дополнительно не зависит.
- `BelTCrypto.Net/BelTCrypto.Net.csproj` — защищённый закрытый ключ и адаптеры к существующим Core-сервисам. Направление зависимости остаётся `Net -> Core`.
- `BelTCrypto.Tests/BelTCrypto.Tests.csproj` — NUnit-тесты публичных API. Новых пакетов и ProjectReference не требуется.
- `README.md` — фактические примеры использования после стабилизации API.

DI, `IServiceCollection`, ASP.NET, EF Core, брокеры и конфигурационная инфраструктура в решении отсутствуют и не добавляются. Доступ осуществляется статическими фабриками, реализации остаются `internal`.

### Компоненты Core

1. **ASN.1-модели** содержат только неизменяемые данные и структурную валидацию. Они не выполняют DER-разбор.
2. **Внутренний DER Reader/Writer** отвечает за TLV, канонические длины, INTEGER, NULL, OCTET STRING и BIT STRING. OID-кодирование делегируется существующему `IBignOidCodec`, без дублирования base-128.
3. **Предметные кодеки** по одному на контракт SA выполняют отображение моделей в DER и обратно. Общие правила находятся в Reader/Writer, доменные правила — в кодеках.
4. **Фабрика** возвращает интерфейсы кодеков. Кодеки не имеют изменяемого состояния.

Существующие интерфейсы и фабрики подписи, транспорта, IBS, ключей и OID уже реализованы в TASK-003…007; дублирующий `BelTBignFactory` не нужен.

### Компоненты Net

1. `SecureBignPrivateKey` хранит параметры кривой и два pinned-массива: маску и XOR-замаскированный d.
2. Managed-провайдеры зависят от соответствующих Core-интерфейсов. Каждый метод получает `ISecureBignPrivateKey`, использует его `Parameters` и вызывает Core внутри `UseKey`.
3. Фабрики создают защищённые ключи и провайдеры с Core-реализациями по умолчанию. Дополнительные публичные конструкторы с зависимостями не требуются.

### SOLID / KISS / YAGNI

- Разбор DER отделён от криптографии и хранения ключей.
- Единый Reader/Writer исключает расхождения в каноничности.
- Провайдеры лишь адаптируют защищённый ключ к существующим сервисам, не реализуют математику повторно.
- Не добавляются CMS, PKCS#8, сертификаты, универсальный ASN.1-парсер, конфигурация и DI.

## 2. Хранилище данных и миграции

Базы данных, EF Core, таблицы, миграции, Outbox/Inbox и файлы конфигурации отсутствуют. Все модели существуют только в памяти процесса.

## 3. Highload, конкурентность и брокеры

Брокеры и фоновые обработчики не добавляются. Кодеки и Core-сервисы без изменяемого состояния могут использоваться параллельно. Экземпляр защищённого ключа рассчитан на последовательные вызовы `UseKey`/`Dispose`, аналогично существующему `SecureCryptoKey`; сложная синхронизация жизненного цикла не входит в контракт.

## 4. Криптография и управление секретами

- При создании `SecureBignPrivateKey` проверяются длина и диапазон d через существующие правила/арифметику Core.
- `_mask` заполняется `RandomNumberGenerator.Fill`; `_maskedKey[i] = d[i] ^ _mask[i]`. Оба массива создаются через `GC.AllocateArray<byte>(..., pinned: true)`.
- `UseKey` выделяет `stackalloc byte[n]`, размаскирует d, вызывает делегат и в `finally` выполняет `CryptographicOperations.ZeroMemory`.
- `Dispose` очищает оба массива, идемпотентен; последующие секретные операции отклоняются.
- Managed-провайдеры не создают управляемых копий d и не возвращают его наружу.
- Открытые параметры, OID, подписи и публичные ключи не маскируются.
- В исключения и логи не включаются значения d, maskedKey, mask или временные буферы.
- `Id` — технический идентификатор экземпляра, а не механизм ротации. Квоты и `kid` не добавляются.

Существующий `BignKeyPair` остаётся совместимым API генерации; новый `ISecureBignPrivateKey` не изменяет его поведение.

## 5. Потоки реализации с изоляцией файлов

Работа делится на три последовательных этапа. Внутри этапа A ветки A1 и A2 можно выполнять параллельно: их файлы не пересекаются. Этап B начинается после объединения A1/A2. Коммиты и worktree не обязательны; при параллельных агентах каждый получает только свою ветку.

### Этап A1 — ASN.1 Core

**Новые публичные модели:**

- `BelTCrypto.Core/BignAlgorithmIdentifier.cs`
- `BelTCrypto.Core/BignAlgorithmParameters.cs`
- `BelTCrypto.Core/BignDomainParameters.cs`
- `BelTCrypto.Core/BignSubjectPublicKeyInfo.cs`

**Новые интерфейсы:**

- `BelTCrypto.Core/Interfaces/IBignAlgorithmIdentifierCodec.cs`
- `BelTCrypto.Core/Interfaces/IBignDomainParametersCodec.cs`
- `BelTCrypto.Core/Interfaces/IBignSubjectPublicKeyInfoCodec.cs`
- `BelTCrypto.Core/Interfaces/IBignSignatureValueCodec.cs`
- `BelTCrypto.Core/Interfaces/IBignKeyTokenCodec.cs`

**Новые реализации:**

- `BelTCrypto.Core/BignDerReader.cs`
- `BelTCrypto.Core/BignDerWriter.cs`
- `BelTCrypto.Core/BignAlgorithmIdentifierCodec.cs`
- `BelTCrypto.Core/BignDomainParametersCodec.cs`
- `BelTCrypto.Core/BignSubjectPublicKeyInfoCodec.cs`
- `BelTCrypto.Core/BignSignatureValueCodec.cs`
- `BelTCrypto.Core/BignKeyTokenCodec.cs`
- `BelTCrypto.Core/Factories/BignAsn1CodecFactory.cs`

**Тесты только этой ветки:**

- `BelTCrypto.Tests/BignAlgorithmIdentifierCodecTests.cs`
- `BelTCrypto.Tests/BignDomainParametersCodecTests.cs`
- `BelTCrypto.Tests/BignSubjectPublicKeyInfoCodecTests.cs`
- `BelTCrypto.Tests/BignSignatureValueCodecTests.cs`
- `BelTCrypto.Tests/BignKeyTokenCodecTests.cs`

Обязательные проверки: три варианта DomainParameters; преобразование LE полей в положительные DER INTEGER и обратно; восстановление `Gx = 0`; опущенный cofactor=1; точные OID; strict DER; trailing bytes; неизвестные алгоритмы; все три длины ключей и подписей; валидация открытого ключа через `IBignKeyService`.

Ветка не изменяет `BignOidCodec.cs`, существующие криптосервисы и файлы Net.

### Этап A2 — защищённые ключи и Net-провайдеры

**Новые интерфейсы:**

- `BelTCrypto.Net/Interfaces/ISecureBignPrivateKey.cs`
- `BelTCrypto.Net/Interfaces/IManagedBignSignatureProvider.cs`
- `BelTCrypto.Net/Interfaces/IManagedBignIdentitySignatureProvider.cs`
- `BelTCrypto.Net/Interfaces/IManagedBignKeyTransportProvider.cs`

**Новые реализации:**

- `BelTCrypto.Net/SecureBignPrivateKey.cs`
- `BelTCrypto.Net/Providers/ManagedBignSignatureProvider.cs`
- `BelTCrypto.Net/Providers/ManagedBignIdentitySignatureProvider.cs`
- `BelTCrypto.Net/Providers/ManagedBignKeyTransportProvider.cs`
- `BelTCrypto.Net/Factories/SecureBignPrivateKeyFactory.cs`
- `BelTCrypto.Net/Factories/ManagedBignProviderFactory.cs`

**Тесты только этой ветки:**

- `BelTCrypto.Tests/SecureBignPrivateKeyTests.cs`
- `BelTCrypto.Tests/ManagedBignProviderTests.cs`

Обязательные проверки: длины 32/48/64; неверные d; Guid; освобождение; исключение делегата; эквивалентность детерминированной подписи/IBS и TryUnwrap Core-эталонам; очистка выхода при ошибке. Аудит `finally` подтверждает затирание временной копии.

Ветка не изменяет файлы Core и общие существующие фабрики Net.

### Этап B — интеграционная приёмка и документация

Выполняется одним разработчиком после A1/A2:

- `BelTCrypto.Tests/BignPublicApiIntegrationTests.cs` — создание всех сервисов и кодеков через фабрики; сквозные сценарии ключ → DER → подпись/проверка и токен → DER → разбор.
- `BelTCrypto.Tests/BignStandardExamplesIntegrationTests.cs` — явная карта Г.1–Г.10 к существующим/новым публичным вызовам без дублирования всего набора векторов.
- `README.md` — раздел bign: параметры, ключи, подпись, транспорт, IBS, ASN.1, защищённое хранение, ограничения hspec и BigInteger.

Если существующие тесты уже полностью покрывают отдельный пункт Г, интеграционный файл ссылается на соответствующий тестовый класс в комментарии/имени проверки и добавляет только недостающий публичный сценарий. Ослаблять или удалять старые тесты запрещено.

`.csproj`, solution, AGENTS.md и чужие тестовые файлы не изменяются без отдельной необходимости и согласования через PM.

## 6. План верификации и отката

После каждой ветки:

```bash
dotnet build BelTCrypto.Net.sln --nologo
dotnet test BelTCrypto.Net.sln --no-build --nologo
```

После интеграции дополнительно:

```bash
dotnet test BelTCrypto.Net.sln --no-build --nologo --filter "FullyQualifiedName~Bign"
git diff --check
git status --short
```

Критерии выхода: 0 ошибок сборки; все тесты PASS; 0 необоснованно пропущенных; новые AC сопоставлены с тестами; файлы проектов не содержат новых зависимостей; README соответствует API.

Откат локальный и файловый: удалить только новые файлы непринятой ветки и восстановить README/дорожную карту из рабочей истории. Существующие Core API и пользовательские данные не затрагиваются. Если QA находит дефект, возврат направляется владельцу соответствующей изолированной ветки; интеграционная документация обновляется после исправления.
