# TASK-004 — Преобразования данных (Приложение А)

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Medium (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-004/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на DER OID-кодирование и строгий разбор | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Сигнатуры OID-кодека | DONE |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | Размещение в Core (например, BignOid) | DONE |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | DONE |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | AC PASS | DONE |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | DONE |

## Правила параллелизации и возвратов
- Независима от TASK-003; зависит только от TASK-002.
- Возвраты qa -> developer по граничным случаям маршаллинга.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
- 2026-12-20 [HANDOVER] pm -> ba: Задача взята в работу; переданы concept.md и выводы TASK-009.
- 2026-12-20 [HANDOVER] ba -> sa: ba-spec.md ready (13 ACs defined).
- 2026-12-20 [HANDOVER] sa -> architector: sa-contracts.md ready (all ACs mapped).
- 2026-12-20 [HANDOVER] architector -> developer: arch-plan.md ready (1 workstream defined).
- 2026-12-20 [HANDOVER] developer -> qa: .NET build and unit tests passing.
- 2026-12-20 [HANDOVER] qa -> pm: qa-report.md PASS (all ACs verified).
- 2026-12-20 [ACCEPTED] pm: Все AC подтверждены, summary.md создан, задача завершена.
