# TASK-011 — roadmap.md — Слой BelTCrypto.Net для brng

- **Current Stage:** pm
- **Status:** DONE (qa: PASS)
- **Pipeline:** Medium (pm -> ba -> sa -> architect -> developer -> qa -> pm)

## Таблица передачи (Handover)

| Step | From | To | Input Artifact | Output Artifact | Exit Criteria | Status |
|---|---|---|---|---|---|---|
| 1 | pm | ba | concept.md | ba-spec.md | AC сформулированы, покрывают п. 1–4 Конкретики concept.md | DONE |
| 2 | ba | sa | ba-spec.md | sa-contracts.md | Контракты интерфейсов/фабрик, коды ошибок BRNG-NET-xxx, правила квот/ротации | DONE |
| 3 | sa | architect | sa-contracts.md | arch-plan.md | Компонентная схема Net-слоя, согласованная с существующими паттернами | DONE |
| 4 | architect | developer | arch-plan.md + sa-contracts.md | код + dev-report.md | Реализация по плану, build зелёный | DONE |
| 5 | developer | qa | dev-report.md + ba-spec.md | qa-report.md | Все AC пройдены, полный dotnet test зелёный (431+ тестов) | DONE |
| 6 | qa | pm | qa-report.md | summary.md | PM верифицирует отчёты против concept.md | DONE |

## Правила возвратов и параллелизма

- `qa -> developer`: при провале AC или падении тестов — возврат с указанием AC/теста.
- `developer -> architect`: при невозможности реализовать контракт без изменения архитектуры.
- `developer -> sa`: при противоречии в контрактах (коды ошибок, сигнатуры).
- Этапы строго последовательные; параллелизм не требуется (single-module feature).
- Изменения в `BelTCrypto.Core` запрещены (concept.md, «Ограничения»).

## Журнал переходов

- 2026-12-27 [INIT] pm -> ba: Задача инициализирована; скоуп согласован с пользователем (провайдеры PRNG + HMAC + HOTP/TOTP/OCRA, SecureCryptoKey-хранение, без формальных квот belt).
- 2026-12-29 [HANDOVER] ba -> sa: ba-spec.md готов, AC-1..AC-10 сформулированы
- 2026-12-29 [HANDOVER] sa -> architect: sa-contracts.md ready (all ACs mapped).
- 2026-12-29 [HANDOVER] architect -> developer: arch-plan.md ready (5 workstreams: WS1 base -> WS2/WS3 parallel -> WS4 factories -> WS5 tests; единственное изменение существующего кода — ISecureCryptoKey.Length + снятие 32-байтного ограничения SecureCryptoKey).
- 2026-12-29 [HANDOVER] developer -> qa: реализация Net-слоя brng завершена, dotnet build без ошибок, полный dotnet test 490/490 зелёные. dev-report.md готов.
- 2026-12-29 [HANDOVER] qa -> pm: qa-report.md PASS (all ACs verified).
- 2026-12-29 [ACCEPT] pm: верифицировано против concept.md; build 0 ошибок, dotnet test 491/491 подтверждены PM; summary.md создан; задача принята, выполняется коммит от имени pm-agent.ai.
