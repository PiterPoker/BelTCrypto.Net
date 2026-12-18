# TASK-003 — Параметры кривых и управление ключами

- **Current Stage:** ba
- **Status:** PENDING
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-003/concept.md, docs/bign-spec296.pdf | ba-spec.md | AC на genec/valec/genkeypair/valpubkey/genk | PENDING |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты типов ключей, кривых, генk | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модулей + хранение констант кривых | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | AC PASS, эталоны Д.1/Д.6/Д.7 | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | PENDING |

## Правила параллелизации и возвратов
- Блокирует TASK-004, TASK-005, TASK-006. Может разрабатываться параллельно с TASK-002 разными разработчиками после готовности arch-plan TASK-002.
- Возвраты qa -> developer по дефектам валидации ключей и genk.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
