# TASK-008 — Интеграция bign в решение

## Реализовано

- Добавлены публичные ASN.1-модели, интерфейсы и фабрика кодеков; реализован строгий DER для AlgorithmIdentifier, DomainParameters, SubjectPublicKeyInfo, подписей и токена ключа.
- Добавлены защищённый закрытый ключ bign в Net и managed-провайдеры ЭЦП, IBS и транспорта ключа.
- Закрытый ключ хранится XOR-замаскированным в pinned-массивах; временные stackalloc-копии затираются в finally, Dispose очищает хранимые массивы.
- Добавлены кодековые, негативные, сквозные и интеграционные тесты; карта Г.1–Г.10 подтверждает наличие всех эталонных сценариев.
- README обновлён описанием bign, примерами API, защищённого ключа и фактической платформой .NET 10.

## Изменённые модули и файлы

- `BelTCrypto.Core/` — 4 ASN.1-модели, DER Reader/Writer, 5 кодеков, 5 интерфейсов и `Factories/BignAsn1CodecFactory.cs`.
- `BelTCrypto.Net/` — `SecureBignPrivateKey`, 4 интерфейса, 3 managed-провайдера и 2 фабрики.
- `BelTCrypto.Tests/` — 9 новых файлов: кодековые, защищённого ключа, managed-провайдеров и интеграционные тесты.
- `README.md` — документация bign и примеры.
- `.ai/tasks/TASK-008/` — concept, roadmap, BA/SA/architecture/dev/QA/DevOps-отчёты и summary.

## Новые контракты / API / схемы / конфиги

- `BignAsn1CodecFactory`: `CreateAlgorithmIdentifier`, `CreateDomainParameters`, `CreateSubjectPublicKeyInfo`, `CreateSignatureValue`, `CreateKeyToken`.
- `SecureBignPrivateKeyFactory.Create` и `ISecureBignPrivateKey` с `UseKey`/`UnmaskInto`.
- `ManagedBignProviderFactory`: `CreateSignature`, `CreateIdentitySignature`, `CreateKeyTransport`.
- Модели `BignAlgorithmIdentifier`, `BignAlgorithmParameters`, `BignDomainParameters`, `BignSubjectPublicKeyInfo`.
- Ошибки BKEY-001…007 и ASN-001…016 описаны в `sa-contracts.md`.
- Новых зависимостей, БД, миграций, конфигураций и секретов нет.

## Известные ограничения / tech debt

- Для hspec вызывающая сторона предоставляет готовое хэш-значение и OID(h); внешние хэш-алгоритмы не реализованы.
- `with-hbelt` использует belt-hash и ограничен уровнем 128 бит.
- Унаследованная арифметика BigInteger не обеспечивает постоянное время секретных вычислений.
- PKCS#8, CMS, сертификаты и приватный ASN.1-контейнер закрытого ключа не добавляются.
- При Release publish сохраняется ранее существующее предупреждение CS0067 о неиспользуемом `BelTEcbCryptoService.OnKeyRotated`.

## Git и проверка

- Ветка: `master`; базовый HEAD при приёмке: `ff87d3b`.
- Коммит TASK-008: `fd4fd70` (`feat: integrate bign asn1 and secure keys`), автор `pm-agent.ai`; README и AGENTS.md включены.
- `dotnet build BelTCrypto.Net.sln --nologo`: 0 ошибок, 0 предупреждений.
- `dotnet test BelTCrypto.Net.sln --no-build --nologo`: **331/331 PASS**, 0 skipped.
- Bign-фильтр: **280/280 PASS**.
- `dotnet publish` Core и Net Release: PASS.
- QA: **PASS**, все AC-1…AC-18; DevOps: **PASS**.
- `git diff --check`: ошибок нет; только стандартное предупреждение LF → CRLF для roadmap.

## Источники

- `docs/bign-2.96/spec/95ASN.tex`, Приложение Д.
- `docs/bign-2.96/spec/bign-module-v2.asn`.
- `docs/bign-2.96/spec/94Test.tex`, Приложение Г.
- `docs/bee2/src/crypto/bign/bign_params.c` — справочная DER-обработка параметров.
