# TASK-006 — Транспорт ключа bign-keytransport

- **Current Stage:** ba
- **Status:** IN_PROGRESS
- **Pipeline:** Medium (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-006/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на send/receive | IN_PROGRESS |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты API транспорта | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модуля в Core | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Эталоны Г.4/Г.5 PASS | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | PENDING |

## Правила параллелизации и возвратов
- Может разрабатываться параллельно с TASK-005 после готовности TASK-003 и TASK-004.
- Возвраты qa -> developer по несовпадению эталонов.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
- 2026-12-20 [START] pm -> ba: Задача назначена следующей после приёмки TASK-005.
