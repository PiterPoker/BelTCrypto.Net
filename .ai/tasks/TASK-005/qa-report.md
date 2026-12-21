# TASK-005 — QA-отчёт

## Итоговый вердикт: PASS

## Матрица критериев приёмки

| AC | Статус | Доказательство |
|---|---|---|
| AC-1 | PASS | Sign_G2_MatchesStandard — точные 48 байт и Verify |
| AC-2 | PASS | Verify_G3_MatchesStandard — опубликованная подпись Г.3 |
| AC-3 | PASS | SignDeterministic_G6_UsesExpectedNonce, SignDeterministic_G7_UsesExpectedNonce |
| AC-4 | PASS | Sign_G2_MatchesStandard, размеры 48/72/96 в тестах |
| AC-5 | PASS | SignHash_LargerCurves_RoundTrip |
| AC-6 | PASS | Sign_RandomSourceRejectsInvalidNonce |
| AC-7 | PASS | Sign_InvalidPrivateKey_ThrowsAndClearsOutput |
| AC-8 | PASS | Verify_InvalidLengthAndS1_ReturnsFalse |
| AC-9 | PASS | Verify_InvalidLengthAndS1_ReturnsFalse, включая S1=0 |
| AC-10 | PASS | Verify_ModifiedInputs_ReturnsFalse |
| AC-11 | PASS | Verify_ModifiedInputs_ReturnsFalse, другой и некорректный OID |
| AC-12 | PASS | Verify_Infinity_ReturnsFalse |
| AC-13 | PASS | Sign_G2_MatchesStandard (буфер 0xA5), очистка при ошибке |
| AC-14 | PASS | Инспекция finally для d/k; theta очищается в принятом BignNonceGenerator |
| AC-15 | PASS | EmptyMessage_RoundTrip |

## Контракты и криптография

- Проверены формулы S0/S1, x_R вместо полного R, диапазоны d/k/S1, валидация Q и DER OID.
- Изменённые сообщение, подпись, Q и OID отклоняются; R=O отклоняется.
- Используется FixedTimeEquals; d/k очищаются в finally; секреты в логах отсутствуют.
- Highload, брокеры, БД, сетевые контракты и ротация ключей неприменимы.

## Результаты прогона

- Независимый `dotnet build BelTCrypto.Net.sln --nologo`: PASS, 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **233/233 PASS**, 0 failed, 0 skipped.
- `git diff --check`: ошибок нет; только стандартные LF→CRLF предупреждения для .ai.
- Дополнительные тесты QA не потребовались.

Дефектов, блокирующих приёмку, не найдено.
