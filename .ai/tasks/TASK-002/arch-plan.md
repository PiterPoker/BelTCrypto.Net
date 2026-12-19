# TASK-002 — arch-plan.md — Архитектурный план математического ядра bign

## 1. Архитектура и границы компонентов

**Затрагиваемый проект:** только `BelTCrypto.Core` (+ тесты в `BelTCrypto.Tests`). Новых проектов, пакетов и зависимостей нет (только BCL).

**Решение по представлению больших чисел (ключевое):**
Внутреннее представление — `System.Numerics.BigInteger` (только BCL, уже используется в `BlockUtils.cs`). Обоснование (KISS/YAGNI):
- Корректность и скорость выхода важнее микрооптимизаций на этом этапе; AC-7 (< 50 мс) выполняется с большим запасом при проективных координатах.
- Представление инкапсулировано за `internal`-классами: замена на фиксированный Montgomery (`Span<uint>`/`UInt128`) в будущем не меняет публичные контракты.
- **Зафиксированный tech debt:** операции не постоянного времени и аллоцируют в куче; для v1 приемлемо (ba-spec §8), отдельным TASK при необходимости — замена на allocation-free реализацию.

**Координаты точек:**
- Публичные `Add`/`Double` — аффинные координаты, формулы п. 4.2.4 стандарта.
- `MultiplyScalar` — внутренне якобиановы координаты (double-and-add с окном), одна инверсия при возврате в аффинные. Это гарантирует AC-7.

**Границы и зависимости (SOLID):**
```
BelTCrypto.Core.Interfaces (public)
  IBignField  <—— реализует —— internal BignField (BignMath helpers)
  IBignCurve  <—— реализует —— internal BignCurve (использует IBignField + internal struct BignPoint)
BelTCrypto.Core.Factories (public, static Create — по конвенции проекта)
  BignFieldFactory.Create(ReadOnlySpan<byte> p) -> IBignField
  BignCurveFactory.Create(IBignField field, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) -> IBignCurve
```
- Публичный API — только little-endian октетные строки + флаги бесконечности (sa-contracts §2). `BigInteger` в публичных контрактах не появляется.
- DI-контейнера в проекте нет — регистрация через статические фабрики, как у всего ядра belt.
- Тесты видят internals через существующий `[assembly: InternalsVisibleTo("BelTCrypto.Tests")]`.

**Проверка простоты модуля** (BR-2): Miller-Rabin с 12 фиксированными базами (первые простые) + отсечение делителями до 1000. Для валидации модуля p — достаточно (вероятность ложного прохода < 4⁻¹²); помечается в коде комментарием.

## 2. Хранилище данных и миграции
Не применимо (вычислительное ядро, состояния нет).

## 3. Highload, конкурентность и брокеры
Не применимо. Контексты поля/кривой иммутабельны после создания — потокобезопасны для read-only использования (фиксируется в XML-doc).

## 4. Криптография и управление секретами
- Ядро не хранит секреты; скаляр/координаты — параметры вызовов, не кэшируются в полях контекстов.
- Чувствительные временные буферы (если появятся при кодировании) очищаются через `CryptographicOperations.ZeroMemory` — в v1 временные `byte[]` не создаются на горячем пути (конвертация LE ↔ BigInteger через `TryWriteBytes` в буферы вызывающего).
- Логирования в ядре нет.

## 5. Потоки реализации (с изоляцией файлов)

**Шаг 1 — поле F_p (базовый, блокирует шаг 2):**
| Файл | Тип | Ответственность |
|---|---|---|
| `BelTCrypto.Core/BignMath.cs` | internal static class | LE↔BigInteger конвертация, Mod/Sub/Mul/Invert/Sqrt/Legendre (над BigInteger), Miller-Rabin |
| `BelTCrypto.Core/Interfaces/IBignField.cs` | public interface | Контракт sa-contracts §2.1 (Add/Sub/Mul/Reduce/Negate/Invert/Sqrt/IsQuadraticResidue/ModulusLengthBits) |
| `BelTCrypto.Core/BignField.cs` | internal class | Валидация p (FIELD-001), реализация через BignMath |
| `BelTCrypto.Core/Factories/BignFieldFactory.cs` | public static class | `Create(ReadOnlySpan<byte> p) -> IBignField` |
| `BelTCrypto.Tests/BignFieldTests.cs` | NUnit | AC-1, AC-2, AC-3 (свойства + эталон F_7 из п. 4.2.2 для арифметики) |

**Шаг 2 — кривая и точки:**
| Файл | Тип | Ответственность |
|---|---|---|
| `BelTCrypto.Core/BignPoint.cs` | internal readonly struct | X, Y (BigInteger), IsInfinity; фабрики Infinity/FromAffine |
| `BelTCrypto.Core/Interfaces/IBignCurve.cs` | public interface | Контракт sa-contracts §2.2 (IsOnCurve/Add/Double/MultiplyScalar, флаги бесконечности) |
| `BelTCrypto.Core/BignCurve.cs` | internal class | Валидация дискриминанта (CURVE-001), аффинные формулы п. 4.2.4, Jacobian double-and-add для MultiplyScalar |
| `BelTCrypto.Core/Factories/BignCurveFactory.cs` | public static class | `Create(IBignField, a, b) -> IBignCurve` |
| `BelTCrypto.Tests/BignCurveTests.cs` | NUnit | AC-4 (E_4,1(F_7)), AC-8, AC-9, AC-6 (негативные) |
| `BelTCrypto.Tests/BignReferenceVectorsTests.cs` | NUnit | AC-5 (эталонные k·G из Прил. Д.1, curve256v1), AC-7 (100 итераций MultiplyScalar, порог 50 мс, `TestContext.Out` для фактического времени) |

Правило: шаги выполняются последовательно одним разработчиком (шаг 2 зависит от шага 1). Параллельных веток нет — пересечений файлов не возникает.

**Конвенции кода (для developer):**
- XML-doc и сообщения об ошибках — на русском, со ссылками на пункты стандарта (п. 4.2.4, п. 5.3).
- Точные тексты ошибок — из таблицы sa-contracts §6 (FIELD-001, FIELD-002, CURVE-001, CURVE-002, ARG-001).
- Комментарии с формулами — по п. 4.2.4; `Sqrt` — ссылка на п. 5.3.
- Файлы — в корне `BelTCrypto.Core` (как `BelTBlock.cs` и др.), интерфейсы/фабрики — в своих папках.

## 6. План верификации и отката
- `dotnet build BelTCrypto.Net.sln` — сборка без ошибок.
- `dotnet test` — все тесты зелёные, включая эталоны Д.1 и E_4,1(F_7).
- **Ограничение среды:** в текущей машине .NET SDK может отсутствовать (см. AGENTS.md). Если `dotnet` недоступен, developer обязан зафиксировать это в отчёте и передать qa инструкцию для прогона на машине с SDK 10.0 — задача в qa уходит с пометкой «сборка не прогонялась локально».
- Откат: новые файлы, независимые от существующего кода — удаление добавленных файлов полностью откатывает изменения (существующие файлы не изменяются).
