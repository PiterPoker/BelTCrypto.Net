# TASK-005 — ЭЦП bign-sign / bign-verify

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-005/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на sign/verify/hspec/hbelt | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты интерфейса подписи | DONE |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модуля подписи в Core | DONE |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | DONE |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Эталоны Г.2/Г.3 PASS | DONE |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | DONE |

## Правила параллелизации и возвратов
- Может разрабатываться параллельно с TASK-006 после готовности TASK-003 и TASK-004.
- Возвраты qa -> developer по несовпадению эталонов.

## Transition Log
- 2026-12-20 [HANDOVER] qa -> pm: qa-report.md PASS (all ACs verified).
- 2026-12-20 [ACCEPT] pm: TASK-005 принята, summary.md готов.
