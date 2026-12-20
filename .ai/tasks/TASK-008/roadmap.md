# TASK-008 — Интеграция bign в решение

- **Current Stage:** ba
- **Status:** IN_PROGRESS
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer (parallel subagents) -> qa -> devops -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-008/concept.md; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на интеграцию и ASN.1 | IN_PROGRESS |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты публичного API | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План слоёв Core/Net, ASN.1-модуль | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS (параллельно: интерфейсы+фабрики, Net-слой, ASN.1) | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Все эталоны Г.1-Г.7 PASS | PENDING |
| 6 | qa | devops | qa-report.md | devops-report.md | Проверка сборки артефактов (отсутствует SDK в среде — фиксируется в отчёте) | PENDING |
| 7 | devops | pm | devops-report.md | summary.md | pm финальная приёмка эпика | PENDING |

## Правила параллелизации и возвратов
- Параллельные ветки разработки: (а) интерфейсы+фабрики Core, (б) слой BelTCrypto.Net, (в) ASN.1.
- Возвраты qa -> developer, devops -> developer.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь.
- 2026-12-21 [START] pm -> ba: Задача активирована после приёмки и коммита TASK-007.
