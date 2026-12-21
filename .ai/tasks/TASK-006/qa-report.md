# TASK-006 — QA-отчёт

## Итоговый вердикт: PASS

Первичный FAIL по очистке выходных буферов исправлен разработчиком; регрессионный тест проходит.

## Матрица критериев приёмки

| AC | Статус | Доказательство |
|---|---|---|
| AC-1 | PASS | Wrap_G4_MatchesStandardAndUnwraps |
| AC-2 | PASS | Unwrap_G5_MatchesStandardAndIsRepeatable |
| AC-3 | PASS | Г.4 включает сценарий Bee2 с X>=16; RoundTrip включает 16 байт |
| AC-4 | PASS | RoundTrip_AllCurvesAndLengths — 16/32/47 байт, три кривые |
| AC-5 | PASS | Wrap_InvalidInputs_Throws |
| AC-6 | PASS | Wrap_InvalidInputs_Throws |
| AC-7 | PASS | Unwrap_InvalidPrivateKeyAndShortToken_ReturnsFalseAndClears |
| AC-8 | PASS | Unwrap_InvalidPrivateKeyAndShortToken_ReturnsFalseAndClears |
| AC-9/AC-10 | PASS | Unwrap_InvalidPoint_ReturnsFalseAndClears |
| AC-11 | PASS | Unwrap_TamperingAndWrongHeader_ReturnFalseAndClear |
| AC-12 | PASS | Wrap_G4 — предзаполненный 0xA5 буфер полностью совпал с эталоном |
| AC-13 | PASS | Инспекция finally для k/theta, очистка X на отказах |
| AC-14 | PASS | Unwrap_G5_MatchesStandardAndIsRepeatable |

## Контракты и криптография

- Проверены theta=kQ/dR, x_R=kG, восстановление y_R, диапазоны d/k и Q.
- Повреждения Y0/Y1, неверный I/d отклоняются без частичного X.
- QA-тест `OutputBuffers_ValidationFailures_AreCleared` подтверждает очистку при ранних исключениях.
- Секреты в логах отсутствуют; сервис stateless. Брокеры и БД неприменимы.
- Дополнительно подтверждена поддержка произвольных длин X после исправления BelTKwp.Unprotect.

## Результаты

- `dotnet build BelTCrypto.Net.sln --nologo`: PASS, 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **242/242 PASS**, 0 failed, 0 skipped.
- Добавлен один QA-регрессионный тест; открытых дефектов нет.
