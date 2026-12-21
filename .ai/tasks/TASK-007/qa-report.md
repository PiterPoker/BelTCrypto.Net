# TASK-007 — QA-отчёт bign-ibs

## Итоговый вердикт: PASS

Все AC-1…18 проверены автоматическими тестами и аудитом кода. Повторный прогон решения: **258/258 PASS**, 0 failed, 0 skipped. Дополнительные тесты QA не потребовались.

## Матрица проверки критериев приёмки

| AC | Статус | Доказательство |
|---|---|---|
| AC-1 | PASS | `TryExtract_G8_MatchesStandard`: побитовые `e`, `R` из Г.8 |
| AC-2 | PASS | `Sign_G9_MatchesStandard`: 48 байт Г.9 и успешная проверка |
| AC-3 | PASS | `Verify_G10_MatchesStandard`: Г.10 возвращает true |
| AC-4 | PASS | `Hbelt_SignatureWithPublicKey_RoundTrip`: 112 байт `S || R`; `Hspec_AllCurves_RoundTrip`: размеры 48/72/96 |
| AC-5 | PASS | Эталоны Г.8–Г.10 и hbelt-круговой тест используют belt-hash |
| AC-6 | PASS | `Hspec_AllCurves_RoundTrip`: извлечение/выработка/проверка на трёх кривых |
| AC-7 | PASS | `SignDeterministic_RepeatsWithoutRandomSource`: одинаковый результат, RNG не вызван; `Sign_G9_MatchesStandard` подтверждает обращение к заданному RNG |
| AC-8 | PASS | `Sign_InvalidPrivateKey_ThrowsAndClearsOutput`: e=0 и e=q |
| AC-9 | PASS | `Sign_InvalidRandomSource_ThrowsAndClearsOutput`: 1024 нулевых кандидата и исключение RNG |
| AC-10 | PASS | `InvalidSignatureLength_Rejected`: 47/49 байт, false и очищенные выходы |
| AC-11 | PASS | `SignatureS1Range_Validated`: S1=q, q+1 и S1=0 |
| AC-12 | PASS | `TryExtract_TamperedSignature_ClearsOutputs` |
| AC-13 | PASS | `InvalidPublicKeys_Rejected`: невалидные Q/R дают false |
| AC-14 | PASS | Аудит `TryExtractHash` и `VerifyHash`: явные проверки `infinity` до выхода/сравнения; false и очистка выходов извлечения |
| AC-15 | PASS | `Verify_TamperedInputs_ReturnsFalse`, `Verify_DifferentOid_ReturnsFalse_AndInvalidOidThrows` |
| AC-16 | PASS | `EmptyIdAndMessage_RoundTrip`: совместно пустые Id/X; реализация допускает их независимо |
| AC-17 | PASS | Предзаполненный выход в Г.9; `Sign_DoesNotChangeInputs` |
| AC-18 | PASS | Аудит `finally`: `ZeroMemory(privateCopy/k/scalar)`; секреты отсутствуют в сообщениях и журналах |

## Проверка контрактов и криптографии

- Формулы извлечения, выработки и проверки соответствуют `docs/bign-2.96/spec/93IBS.tex`, В.2.3–В.2.5; вычитание точки реализовано инверсией y и сложением.
- OID(h) проходит существующий строгий DER-декодер; в контрольный хэш входит OID(h), а не OID алгоритма bign 21/22.
- Контрольная часть сравнивается через `CryptographicOperations.FixedTimeEquals`.
- При невалидных S, Q/R, S1 и повреждённых данных возвращается false; ошибки программного контракта отделены исключениями.
- При неуспешном извлечении e/R очищаются, при ошибке выработки очищается подпись; входы не изменяются.
- Highload, брокеры, идемпотентность событий, БД и конфигурация неприменимы. Сервис не хранит изменяемого состояния.
- Новых зависимостей, жёстко заданных секретов, слабых примитивов и логирования секретов нет.

## Результаты прогона

- `dotnet build BelTCrypto.Net.sln --nologo`: успешно, **0 ошибок, 0 предупреждений**.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **258 пройдено, 0 не пройдено, 0 пропущено**.
- Дополнительных файлов QA не создано, кроме настоящего отчёта.

## Найденные дефекты

Дефектов, блокирующих приёмку, не найдено. Наследованное ограничение по постоянному времени `BigInteger` остаётся в техническом долге и не противоречит ранее принятому объёму.
