# TASK-006 — Транспорт ключа bign-keytransport

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Medium (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-006/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на send/receive | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты API транспорта | DONE |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модуля в Core | DONE |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | DONE |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Эталоны Г.4/Г.5 PASS | DONE |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | DONE |

## Правила параллелизации и возвратов
- Может разрабатываться параллельно с TASK-005 после готовности TASK-003 и TASK-004.
- Возвраты qa -> developer по несовпадению эталонов.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
- 2026-12-20 [START] pm -> ba: Задача назначена следующей после приёмки TASK-005.
- 2026-12-20 [HANDOVER] ba -> sa: ba-spec.md ready (14 ACs defined).
- 2026-12-20 [HANDOVER] sa -> architector: sa-contracts.md ready (all ACs mapped).
- 2026-12-20 [HANDOVER] architector -> developer: arch-plan.md ready (1 workstream defined).
- 2026-12-20 [HANDOVER] developer -> qa: .NET build and unit tests passing.
- 2026-12-20 [RETURN] qa -> developer: FAIL — выходные буферы не очищаются при ошибках ранней валидации.
- 2026-12-20 [FIX] developer -> qa: Очистка выходов при всех ошибках исправлена, 242/242 PASS.
- 2026-12-20 [HANDOVER] qa -> pm: qa-report.md PASS (all ACs verified).
- 2026-12-20 [ACCEPT] pm: TASK-006 принята, summary.md готов.
