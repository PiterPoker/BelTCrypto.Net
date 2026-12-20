# TASK-004 — QA-отчёт

## Итоговый вердикт: PASS

Реализация соответствует `concept.md`, `ba-spec.md`, `sa-contracts.md` и `arch-plan.md`. Все AC-1…AC-13 проверены автоматическими тестами и просмотром границ контракта.

## Матрица критериев приёмки

| AC | Статус | Подтверждение |
|---|---|---|
| AC-1 | PASS | `BeltHashOid_MatchesStandardVector` — точный эталон `06092A7000020022651F51` и круговое преобразование |
| AC-2 | PASS | `CurveOids_RoundTrip` — три OID и DER кривых |
| AC-3 | PASS | `Base128Boundaries_RoundTrip` — 0, 127, 128, 16383, 16384, `uint.MaxValue` |
| AC-4 | PASS | `Base128Boundaries_RoundTrip` — минимальные base-128-представления, ноль `00` |
| AC-5 | PASS | `LengthForms_AreCanonical` — 127/128 байт и круговое преобразование |
| AC-6 | PASS | `LengthForms_AreCanonical(256, true)` — двухбайтовая big-endian длина |
| AC-7 | PASS | `InvalidDottedOid_Throws`, `NullAndShortInputs_Throw` — пустые, нечисловые, отрицательные и недопустимые первые компоненты |
| AC-8 | PASS | `FirstComponentTwo_AllowsLargeSecond` — второй `>=40`, граница объединённого `uint` |
| AC-9 | PASS | `InvalidStructure_Throws` — тег, пустое значение, неопределённая/обрезанная/несовпадающая длина, trailing bytes |
| AC-10 | PASS | `NonCanonicalLength_Throws` — длинная форма `<128`, ведущий ноль, несоответствие длины |
| AC-11 | PASS | `InvalidBase128_Throws` — обрыв и `80 00` |
| AC-12 | PASS | `OverflowBase128_Throws`, `InvalidDottedOid_Throws`, `FirstComponentTwo_AllowsLargeSecond` — переполнения без результата |
| AC-13 | PASS | `Encoding_IsDeterministicAndDoesNotMutateInput` — повторное кодирование, входная коллекция, DER round-trip |

## Проверка контрактов и защиты данных

- Публичный доступ проверен через `BignOidCodecFactory.Create()` и `IBignOidCodec`; реализация `internal`.
- Просмотрены проверки всех длин и смещений: декодирование ограничено объявленным `V`, trailing bytes отклоняются, арифметика base-128 проверяет диапазон до умножения.
- Ошибки соответствуют кодам `OID-001`…`OID-009`; частичные результаты не возвращаются.
- Реализация не имеет изменяемых полей, внешнего состояния, секретов, журналов и опасных криптографических примитивов.
- Highload, брокеры, идемпотентность сообщений, подписи и ключи не применяются к задаче.

## Результаты прогона

- `dotnet build BelTCrypto.Net.sln --nologo` — PASS, 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo` — **222/222 PASS**, 0 failed, 0 skipped.
- Дополнительные QA-тесты не потребовались: существующий новый набор покрывает все AC и критические границы.

## Найденные дефекты

Дефектов не найдено.
