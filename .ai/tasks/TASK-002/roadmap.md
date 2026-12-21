# TASK-002 — Арифметика больших чисел и ЭК

- **Current Stage:** pm
- **Status:** DONE
- **Pipeline:** Complex (pm -> ba -> sa -> architector -> developer -> qa -> pm)

## Handover Table

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | TASK-002/concept.md, docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md | AC на арифметику F_p и операции ЭК | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | API-контракты типов (поле, точка, кривая) | DONE |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | Выбор big-int реализации, план модулей Core | DONE |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test PASS | DONE |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Все AC PASS | DONE |
| 6 | qa | pm | qa-report.md | summary.md | pm приёмка | IN_PROGRESS |

## Правила параллелизации и возвратов
- Возврат qa -> developer: дефекты арифметики, граничные случаи.
- Возврат developer -> architector: несоответствие arch-plan реальности.
- Блокирует TASK-003, TASK-004, TASK-005, TASK-006, TASK-007.

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Задача поставлена в очередь после анализа эпика TASK-001.
- 2026-12-18 [GO] pm -> ba: Пользователь дал go-ahead, задача активирована (коммит 68e6efb).
- 2026-12-18 [HANDOVER] ba -> sa: ba-spec.md ready (10 AC defined).
- 2026-12-18 [HANDOVER] sa -> architector: sa-contracts.md ready (all 10 ACs mapped).
- 2026-12-18 [HANDOVER] architector -> developer: arch-plan.md ready (2 sequential workstreams: F_p field, then EC curve; BigInteger internal, Jacobian scalar mult).
- 2026-12-19 [HANDOVER] developer -> qa: код и тесты реализованы, эталоны верифицированы вычислительно (Bee2 + Д.1/Д.2). Локальная сборка невозможна (нет .NET SDK) — QA обязан выполнить dotnet build/test на машине с SDK 10.0 (см. dev-report.md).
- 2026-12-19 [RETURN] qa -> pm: FAIL по формальному признаку — AC-10 не подтверждён (в среде нет .NET SDK, прогон невозможен). AC-1..AC-9 верифицированы вычислительно, дефектов кода нет. Требуется решение pm: установка SDK и прогон, либо приёмка.
- 2026-12-19 [RESOLVE] pm: пользователь разрешил установку SDK; winget установил .NET SDK 10.0.405. Прогон: build OK, test 81/81 PASS (фикс: TestBit -> сдвиг+маска). Задача принята.
- 2026-12-19 [DONE] pm: summary.md создан, TASK-002 закрыт.
- 2026-12-20 [AUDIT] TASK-009: выявлены и исправлены неполная запись LE-буфера и отсутствие проверки x<p; обновлён комментарий диапазона координат. Повторный QA PASS, 180/180 тестов.
