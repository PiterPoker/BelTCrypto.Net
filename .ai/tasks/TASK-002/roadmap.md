# TASK-002 — Арифметика больших чисел и ЭК

- **Current Stage:** ba
- **Status:** IN_PROGRESS
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-001/concept.md, docs/bign-spec296.pdf | ba-spec.md | AC на арифметику F_p и операции ЭК | PENDING |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | API-контракты типов (поле, точка, кривая) | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | Выбор big-int реализации, план модулей Core | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Все AC PASS | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | PENDING |

## Правила параллелизации и возвратов
- Возврат qa -> developer: дефекты арифметики, граничные случаи.
- Возврат developer -> architector: несоответствие arch-plan реальности.
- Блокирует TASK-003, TASK-004, TASK-005, TASK-006, TASK-007.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь после анализа эпика TASK-001.
