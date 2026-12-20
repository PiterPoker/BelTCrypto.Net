# TASK-005 — ЭЦП bign-sign / bign-verify

- **Current Stage:** ba
- **Status:** PENDING
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-005/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на sign/verify/hspec/hbelt | PENDING |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты интерфейса подписи | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модуля подписи в Core | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Эталоны Г.2/Г.3 PASS | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | PENDING |

## Правила параллелизации и возвратов
- Может разрабатываться параллельно с TASK-006 после готовности TASK-003 и TASK-004.
- Возвраты qa -> developer по несовпадению эталонов.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
