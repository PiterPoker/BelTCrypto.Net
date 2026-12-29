# TASK-010 — roadmap.md — Реализация СТБ 34.101.47-2017 (brng)

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Complex (pm -> ba -> sa -> architect -> developer (параллельно) -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|------|------|----|----------------|-----------------|---------------|--------|
| 1 | pm | ba | concept.md | ba-spec.md | Требования, сценарии, граничные случаи и проверяемые Acceptance Criteria из текста `docs/brng/spec/` с учётом Поправки | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты интерфейсов (IPseudorandomGenerator, IOtp* и др.), схемы ASN.1, коды ошибок | DONE |
| 3 | sa | architect | sa-contracts.md | arch-plan.md | Размещение классов/интерфейсов/фабрик в Core, низкоуровневый дизайн, low-allocation стратегия | DONE |
| 4 | architect | developer (3 параллельных потока) | arch-plan.md | код + тесты | (а) HMAC + PRNG-CTR + PRNG-HMAC; (б) OTP (HOTP/TOTP/OCRA); (в) ASN.1-кодеки — реализованы, тесты Приложения Б зелёные | DONE |
| 5 | developer | qa | код, dev-report.md | qa-report.md | Все Acceptance Criteria покрыты, эталонные векторы Приложения Б (с Поправкой) пройдены, `dotnet build`/`dotnet test` без ошибок | DONE |
| 6 | qa | pm | qa-report.md | summary.md | QA PASS, соответствие concept.md подтверждено | PENDING |

## Правила возвратов и параллелизации

- `qa -> developer`: дефекты реализации/несоответствие векторам — возврат с указанием механизма и пункта стандарта.
- `qa -> architect`: несоответствие архитектуры контрактам — возврат на шаг 3.
- Разработка после arch-plan.md идёт тремя независимыми потоками (PRNG / OTP / ASN.1); интеграция — в шаге qa (единая сборка и прогон всех тестов).
- Все фиксации источника истины: текст `docs/brng/spec/` приоритетнее `docs/bee2`.

## Transition Log

- 2026-12-27 [INIT] pm -> ba: Задача инициализирована
- 2026-12-27 [HANDOVER] ba -> sa: ba-spec.md ready (10 ACs).
- 2026-12-27 [HANDOVER] sa -> architect: sa-contracts.md ready (all 10 ACs mapped).
- 2026-12-27 [HANDOVER] architect -> developer: arch-plan.md ready (3 workstreams: A PRNG/HMAC, B OTP, C OID; A -> (B || C)).
- 2026-12-27 [HANDOVER] developer -> qa: потоки A, B, C реализованы (430/430 тестов зелёные). Отклонение по эталону bee2: паддинг OCRA-Q — 128 октетов (1024 бит), |Q|≤q не проверяется; sa-contracts.md скорректирован. (полный стандарт brng: HMAC, PRNG-CTR, PRNG-HMAC, OTP, ASN.1; только Core). План утверждён пользователем.
- 2026-12-27 [PROGRESS] developer (Поток A): HMAC + PRNG-CTR + PRNG-HMAC реализованы, все векторы Приложения Б зелёные (369/369 тестов). Потоки B и C — в работе у параллельных потоков.
- 2026-12-27 [HANDOVER] qa -> pm: qa-report.md PASS (все AC-1..AC-10 верифицированы независимой сверкой векторов с docs/brng/spec/93Test.tex; build 0/0; test 431/431 зелёные; добавлен 1 тест на ведущие нули).
- 2026-12-27 [ACCEPT] pm: задача принята, summary.md создан; build 0 ошибок, test 431/431. TASK-010 завершена.
- 2026-12-27 [COMMIT] pm: задача скоммичена в master как 0fa02a5 после независимой проверки build 0/0, test 431/431.
