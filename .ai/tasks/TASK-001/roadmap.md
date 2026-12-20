# TASK-001 — Анализ СТБ 34.101.45-2013 и декомпозиция

- **Current Stage:** pm
- **Status:** IN_PROGRESS
- **Pipeline:** Complex (ba -> sa -> architector -> developer -> qa -> pm), для каждой подзадачи TASK-002..TASK-009 — свой цикл

## Handover Table (этапная дорожная карта эпика)

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | concept.md (настоящий файл), docs/bign-spec296.pdf; docs/bign-2.96/spec/; docs/bee2/ | ba-spec.md по выбранной подзадаче | AC покрывают пункты стандарта | PENDING |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты API/форматов согласованы | PENDING |
| 3 | sa | architector | sa-contracts.md | arch-plan.md | План модулей, выбор реализации big-int | PENDING |
| 4 | architector | developer | arch-plan.md | код + тесты | dotnet build/test зелёные | PENDING |
| 5 | developer | qa | код, ba-spec.md | qa-report.md | Все AC PASS, эталоны Прил. Г пройдены | PENDING |
| 6 | qa | pm | qa-report.md | summary.md | pm подтвердил соответствие concept.md | PENDING |

## Правила параллелизации и возвратов
- Подзадачи с общей зависимостью (TASK-004 и TASK-005) могут идти параллельно через worktree-разработку после завершения TASK-003.
- Возврат от qa: developer устраняет дефекты, повторная передача в qa.
- Возврат от sa/architector: предыдущей роли с фиксацией причины в Transition Log.
- TASK-006 активируется отдельным решением пользователя (второй этап).

## Transition Log
- 2026-12-18 [INIT] pm -> ba: Эпик инициализирован, декомпозиция на TASK-001..TASK-007 утверждена, ожидается go-ahead пользователя для старта TASK-001 (арифметика ЭК).
