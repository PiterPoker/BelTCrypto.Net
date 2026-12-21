# TASK-004 — summary.md — DER-кодирование идентификаторов объектов

## Реализовано

- Добавлен единый DER-кодек OID по Приложению А СТБ 34.101.45-2013 с Поправкой 1: точечная запись и компоненты `uint` → DER, строгое декодирование в компоненты и строку.
- Реализованы base-128, короткая/длинная длина, проверки каноничности, точного размера, trailing bytes и переполнений.
- Эталон belt-hash `06092A7000020022651F51` и OID трёх встроенных кривых подтверждены тестами.
- QA приняла все AC-1…AC-13; полный прогон — **222/222 PASS**, 0 failed, 0 skipped.

## Изменённые модули и файлы

- `BelTCrypto.Core/Interfaces/IBignOidCodec.cs` — новый публичный контракт.
- `BelTCrypto.Core/BignOidCodec.cs` — внутренняя реализация.
- `BelTCrypto.Core/Factories/BignOidCodecFactory.cs` — фабрика создания.
- `BelTCrypto.Tests/BignOidCodecTests.cs` — эталонные, круговые и негативные тесты.
- `.ai/tasks/TASK-004/` — concept, roadmap, BA/SA/architecture/dev/QA-отчёты и summary.

## Новые контракты / API / схемы / конфиги

- `IBignOidCodec`: `Encode(string)`, `Encode(IReadOnlyList<uint>)`, `Decode(ReadOnlySpan<byte>)`, `DecodeToString(ReadOnlySpan<byte>)`.
- `BignOidCodecFactory.Create()`.
- Коды ошибок `OID-001`…`OID-009`; описания — в `sa-contracts.md`.
- Новых зависимостей, БД, миграций, настроек и секретов нет.

## Известные ограничения / tech debt

- Поддерживаемый диапазон каждого компонента и первого объединённого числа — `0..UInt32.MaxValue`; большие значения явно отклоняются.
- ASN.1-структуры `AlgorithmIdentifier`, `ECParameters`, `SubjectPublicKeyInfo` остаются в TASK-008.
- Коммит реализации не создавался.

## Git и проверка

- Ветка: `master`; базовый HEAD: `f547c21`.
- `dotnet build BelTCrypto.Net.sln --nologo`: 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **222/222 PASS**.
- `git diff --check`: ошибок нет; стандартное предупреждение LF→CRLF для roadmap.

## Источники

- `docs/bign-2.96/spec/91BER.tex`, Приложение А, строки 7–82.
- `docs/bign-2.96/spec/99Errata.tex`, Поправка 1 к длинной форме длины, строки 40–49.
