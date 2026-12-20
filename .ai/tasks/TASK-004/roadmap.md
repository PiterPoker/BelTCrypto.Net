# TASK-004 — Преобразования данных (Приложение А)

- **Current Stage:** ba
- **Status:** PENDING
- **Pipeline:** Medium (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-004/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на DER OID-кодирование и строгий разбор | PENDING |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Сигнатуры OID-кодека | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | Размещение в Core (например, BignOid) | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | AC PASS | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | PENDING |

## Правила параллелизации и возвратов
- Независима от TASK-003; зависит только от TASK-002.
- Возвраты qa -> developer по граничным случаям маршаллинга.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
