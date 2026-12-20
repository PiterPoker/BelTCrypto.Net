# AGENTS.md — BelTCrypto.Net

Руководство для AI-агентов, работающих с этим проектом. Все выводы основаны на фактическом содержимом репозитория.

## Обзор проекта

**BelTCrypto.Net** — высокопроизводительная реализация национального стандарта Республики Беларусь **СТБ 34.101.31-2020 (belt)** на C# / .NET. Библиотека покрывает все алгоритмы стандарта: базовый блочный шифр `belt-block` (128/192/256 бит), `belt-hash`, `belt-compress`, режимы `ECB`, `CBC`, `CFB`, `CTR`, `MAC`, аутентифицированное шифрование `belt-dwp` и `belt-che`, управление ключами (`belt-keyexpand`, `belt-keyrep`, `belt-kwp`), дисковое шифрование (`belt-bde`, `belt-sde`) и форматное шифрование (`belt-fmt`).

Репозиторий: https://github.com/PiterPoker/BelTCrypto.Net. Лицензия — MIT (`LICENSE.txt`).

## Технологический стек

- **Платформа:** `net10.0` (все три проекта). README упоминает .NET 8.0+/9.0, но фактический `TargetFramework` в `.csproj` — `net10.0`.
- **Язык:** C# с `LangVersion latest` (в тестах), `ImplicitUsings` и `Nullable` включены во всех проектах.
- **Оптимизация:** код написан в стиле low-allocation — `Span<T>`/`ReadOnlySpan<T>`, `stackalloc`, `BinaryPrimitives`, `GC.AllocateArray(pinned: true)`, `[MethodImpl(MethodImplOptions.AggressiveInlining)]`.
- **Зависимости:** внешних зависимостей у библиотек нет (только BCL). Внешние пакеты — только в тестах: NUnit 4.3.2, NUnit3TestAdapter 5.0.0, Microsoft.NET.Test.Sdk 17.14.0, NUnit.Analyzers 4.7.0, coverlet.collector 6.0.4.

## Структура решения

Решение `BelTCrypto.Net.sln` содержит три проекта:

### `BelTCrypto.Core/` — математическое ядро
- Каждый алгоритм стандарта — отдельный класс: `BelTBlock`, `BelTEcb`, `BelTCbc`, `BelTCfb`, `BelTCtr`, `BelTMac`, `BelTDwp`, `BelTChe`, `BelTBde`, `BelTSde`, `BelTFmt`, `BelTKwp`, `BeltHash`, `BelTCompressor`, `BelTKeyService`, `BelTWideBlock`.
- `BelTMath.cs` — низкоуровневые операции над 32-битными словами (функции `G`, `H`), таблица констант `H` и операции в поле Галуа (`GfBlock`). Класс публичный (`public static`), константы `H` используются и в тестах.
- `BlockUtils.cs` — хелперы чтения/записи блоков в little-endian.
- `Interfaces/` — контракты. Иерархия абстракций: базовые `IEncryptor`/`IDecryptor` (без IV), `IEncryptorVI`/`IDecryptorVI` (с синхропосылкой), `ISymmetricStreamCipher`, `IMessageAuthenticationCode`, `IAuthenticatedEncryption`, `ICompressor`, `IDiskEncryption`; конкретные `IBelT*` — тонкие наследники. Комментарии в интерфейсах ссылаются на пункты стандарта (например «7.6.1», «п. 7.8», «Приложение В») — эти ссылки должны сохраняться.
- `Factories/` — статические фабрики (`BelTBlockFactory`, `BelTHashFactory`, `BelTEcbFactory` и т.д.), возвращающие интерфейсы: `public static IBelTBlock Create() => new BelTBlock();`. Это единственная точка создания объектов ядра снаружи — конкретные классы ядра объявлены `internal`.

### `BelTCrypto.Net/` — слой управления ключами и высокоуровневый API
- `Interfaces/` — `ISecureCryptoKey`, `ISessionKeyManager`, `IKeyQuotaTracker`.
- `SecureCryptoKey.cs` — ключ, хранящийся в виде XOR-маски в pinned-массивах; размаскировка только в `stackalloc`-буфер с обязательным `CryptographicOperations.ZeroMemory` в `finally`.
- `SessionKeyManager.cs` — вывод рабочих (сессионных) ключей из мастер-ключа через `belt-keyrep` (`IBelTKeyService.Rep`) с счётчиком ротации.
- `InMemoryQuotaTracker.cs` — атомарный (через `ConcurrentDictionary`) учёт криптографической квоты ключа; лимиты из Приложения В стандарта (2³² блоков для ECB/CBC/CFB/DWP/MAC, 2⁶⁴ для CTR, реализовано как `long.MaxValue`). При превышении выбрасывается `CryptographicException`.
- `KeyQuotaExceededException.cs`, `BelTEncryptionMode.cs` — enum режимов (`Ecb, Cbc, Cfb, Ctr, Mac, Dwp`).
- `Providers/` — пары `IManaged*Provider`/Managed*Provider для ECB/CBC/CFB/CTR/MAC/DWP. Провайдер принимает `ISecureCryptoKey`, проверяет/захватывает квоту, размаскирует ключ на стек, вызывает ядро и затирает ключ. Для MAC квота списывается на 1 сообщение, для остальных — за блок (16 байт, округление вверх).
- `Services/BelTEcbCryptoService.cs` — сервис потокового шифрования с автоматической ротацией ключей и событием `OnKeyRotated` (uint-маркер ротации, который надо записывать рядом с шифротекстом).
- `Factories/` — `SecureCryptoKeyFactory`, `SessionKeyManagerFactory`, `KeyQuotaTrackerFactory`, `ManagedProviderFactory`.

### `BelTCrypto.Tests/` — тесты NUnit
- Один файл тестов на алгоритм (`BelTBlockTests`, `BelTCbcTests`, `BelTHashTests`, ...), плюс интеграционный `BelTEcbCryptoServiceIntegrationTests.cs` и `HelperExtensions.cs`.
- Критерий верности — **эталонные векторы из Приложения А стандарта СТБ 34.101.31** (таблицы `H` из `BelTMath` берутся как ключи/данные из примеров А.1 и т.п.). В тестах бывают «трассы» — пошаговые промежуточные значения `(a, b, c, d)` из примеров стандарта.
- Обязательный `using NUnit.Framework` задан глобально через `<Using Include="NUnit.Framework" />` в `.csproj`.

## Сборка и тестирование

```bash
dotnet build              # сборка решения
dotnet test               # запуск всех тестов (NUnit)
```

Требуется .NET SDK 10.0 (в соответствии с `net10.0`). Внешних скриптов сборки, CI-конфигураций (`.github/`, Azure DevOps и т.п.), Dockerfile или скриптов деплоя в репозитории нет — деплой не настроен, проект поставляется как библиотека.

## Соглашения по коду

- **Язык документации и комментариев — русский.** XML-doc и комментарии пишутся по-русски, термины стандарта (синхропосылка, имитовставка, шифротекст) используются как есть. Новый код должен следовать этому стилю.
- **Криптографическая гигиена обязательна:**
  - чистые (размаскированные) ключи живут только в `stackalloc`-буферах и обязательно затираются `CryptographicOperations.ZeroMemory` в `finally`;
  - ключи при хранении маскируются XOR со случайной маской в pinned-массивах;
  - никаких аллокаций в куче на горячем пути криптоопераций (`Span<T>`, `stackalloc`).
- Проверка входных данных — явными `ArgumentException` с русскоязычными сообщениями (например «Ключ — 256 бит.», «Вектор инициализации (IV) для belt-cbc должен быть 16 байт (128 бит).»). Ключ BelT — строго 32 байта (256 бит), IV — 16 байт, имитовставка MAC — 8 байт.
- Реализации алгоритмов комментируются ссылками на пункты стандарта («Шаг 5: Цикл i = 8...1») — при изменении логики обновляйте и эти комментарии.
- Пространства имён отражают структуру: `BelTCrypto.Core`, `BelTCrypto.Core.Interfaces`, `BelTCrypto.Core.Factories`, `BelTCrypto.Net`, `BelTCrypto.Net.Providers`, `BelTCrypto.Net.Services`, `BelTCrypto.Tests`.
- Именование: классы реализаций `BelT*` (файл = класс), интерфейсы `I*`, фабрики `*Factory` со статическим методом `Create`.
- `.gitignore` — стандартный VisualStudio-шаблон (+ `.idea/`, `.vscode/`, `docs/`). Коммит-сообщения в истории — на английском (`feat: ...`, `docs: ...`, conventional commits).

## Справочные материалы и источники

- Перед составлением задач, разработкой и тестированием проверяйте дополнительную информацию в локальной папке `docs/`: тексты стандартов, поправки, исходники эталонных реализаций и контрольные примеры могут уточнять требования, форматы данных и граничные случаи.
- Для bign используйте первичный TeX-текст `docs/bign-2.96/spec/`, реализацию `docs/bee2/src/crypto/bign/` и тесты `docs/bee2/test/crypto/bign_test.c`. При расхождении реализации с текстом стандарта источником истины является стандарт с учётом официальных поправок.
- Если необходимой информации в `docs/` нет, ищите альтернативные источники: официальные тексты ТНПА и поправки, профильные стандарты, проверенные эталонные реализации и опубликованные контрольные векторы. Не выдумывайте отсутствующие требования и не переносите поведение справочной реализации без проверки по стандарту.
- Использованные источники указывайте в артефактах задачи: путь или URL, версия/редакция, раздел или функция. Новые внешние материалы при необходимости сохраняйте в `docs/`; папка игнорируется Git и предназначена для локальных справочных данных.

## Стратегия тестирования

- Эталон — Приложение А СТБ 34.101.31-2020: каждый тест сравнивает результат с официальным примером стандарта (часто через пошаговую трассу состояния).
- Фреймворк — NUnit 4 (`[TestFixture]`, `[SetUp]`, `[Test]`, `[Description]`); логирование в тестах — через `TestContext.Out.WriteLine`.
- Интеграционные сценарии собираются через фабрики (как `BelTEcbCryptoServiceIntegrationTests`), без мок-фреймворков.

## Ветки и процесс

- Основная ветка — `master`; разработка идёт через `develops` и `develops-asymmetric` (последняя, судя по имени, — под асимметричную криптографию, которой в ядре пока нет). Изменения приходят через pull request'ы из `develops` в `master`.

## Важные замечания

- README указывает .NET 8.0+/9.0 и C# 12/13, но проекты собраны под `net10.0` — при расхождении доверяйте `.csproj`.
- Локальная среда, в котором выполнялась разведка проекта, не содержит .NET SDK, поэтому `dotnet build`/`dotnet test` в ней не запускались — убедитесь в прохождении тестов в среде с установленным SDK 10.0 перед внесением изменений.
