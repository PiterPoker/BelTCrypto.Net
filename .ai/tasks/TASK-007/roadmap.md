# TASK-007 — Идентификационная подпись bign-ibs-* (опционально)

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-007/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на извлечение/формирование/проверку | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты API ИБ-подписи | DONE |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модуля в Core | DONE |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | DONE |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Эталоны Г.8-Г.10 PASS | DONE |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | DONE |

## Правила параллелизации и возвратов
- Запускается только после PASS по TASK-005.
- Возвраты qa -> developer по несовпадению эталонов.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь этапа 2.
- 2026-12-20 [START] pm -> ba: Задача активирована после приёмки TASK-006 и назначена следующей.
- 2026-12-20 [HANDOVER] ba -> sa: ba-spec.md ready (18 ACs defined).
- 2026-12-20 [HANDOVER] sa -> architector: sa-contracts.md ready (all ACs mapped).
- 2026-12-21 [HANDOVER] architector -> developer: arch-plan.md ready (1 workstream defined).
- 2026-12-21 [HANDOVER] developer -> qa: .NET build and unit tests passing.
- 2026-12-21 [HANDOVER] qa -> pm: qa-report.md PASS (all ACs verified).
- 2026-12-21 [ACCEPT] pm: Concept and AC-1..AC-18 verified; TASK-007 accepted.
