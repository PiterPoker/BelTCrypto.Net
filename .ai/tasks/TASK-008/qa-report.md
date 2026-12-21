# TASK-008 — QA-отчёт

## Итоговый вердикт: PASS

Все AC-1…AC-18 проверены автоматическими тестами и аудитом реализации. Дополнительные тесты на этапе QA не потребовались.

## Матрица критериев приёмки

| AC | Статус | Доказательство |
|---|---|---|
| AC-1 | PASS | `BignPublicApiIntegrationTests.CoreFactories_ReturnPublicContracts`: все фабрики возвращают публичные интерфейсы. |
| AC-2 | PASS | `BignSignatureServiceTests`, `BignKeyTransportTests`, `ManagedBignProviderTests`: Г.2–Г.7 и сохранённые Core-контракты. |
| AC-3 | PASS | `BignIdentitySignatureTests`, `ManagedBignProviderTests`: Г.8–Г.10, managed IBS. |
| AC-4 | PASS | `SecureBignPrivateKeyTests`; аудит `SecureBignPrivateKey`: pinned `_maskedKey`/`_mask`, проверка длины и диапазона. |
| AC-5 | PASS | `SecureBignPrivateKeyTests`: повторный Dispose и ObjectDisposedException; аудит ZeroMemory обоих массивов. |
| AC-6 | PASS | Тесты исключений `SecureBignPrivateKeyTests`/`ManagedBignProviderTests`; аудит `finally` в `UseKey` и всех провайдерах. |
| AC-7 | PASS | `ManagedBignProviderTests`: эквивалентность Core для детерминированной ЭЦП, IBS и TryUnwrap. |
| AC-8 | PASS | `BignAlgorithmIdentifierCodecTests`: допустимые алгоритмы, DER round-trip и повторное кодирование. |
| AC-9 | PASS | `BignDomainParametersCodecTests`: specified/named/implicit, LE ↔ INTEGER, Gx=0, cofactor. |
| AC-10 | PASS | `BignSubjectPublicKeyInfoCodecTests`: все уровни, round-trip, согласованность параметров и ключа. |
| AC-11 | PASS | `BignSignatureValueCodecTests`: Signature BIT STRING, SignatureValue и IdSignatureValue OCTET STRING. |
| AC-12 | PASS | Негативные тесты всех кодеков: truncation, trailing bytes, теги, длины, INTEGER, OID, unused bits. |
| AC-13 | PASS | `BignAlgorithmIdentifierCodecTests`, `BignDomainParametersCodecTests`: ASN-005…009 для неизвестных/несовместимых значений. |
| AC-14 | PASS | `BignStandardExamplesIntegrationTests`: карта Г.1–Г.10; соответствующие эталонные тесты выполняются в полном прогоне. |
| AC-15 | PASS | Изменённые подписи/сообщения/ключи в Core- и integration-тестах; ASN-015 для невалидного публичного ключа. |
| AC-16 | PASS | Полный build: 0 ошибок/предупреждений; test: 331/331 PASS, 0 skipped. |
| AC-17 | PASS | Аудит README: фабрики, параметры, подпись, защищённый ключ, hspec/hbelt и ограничение BigInteger соответствуют API. |
| AC-18 | PASS | `.csproj` не изменены; `git status` подтверждает отсутствие новых зависимостей. |

## Проверка контрактов и криптографии

- DER Reader отклоняет неопределённую и неминимальную длину, усечение, trailing bytes, неправильные теги, отрицательный/неминимальный INTEGER и неиспользуемые биты BIT STRING.
- DomainParameters проверяет версию, bign-primefield, положительные p/q, размеры полей, seed и cofactor; base содержит только Gy.
- SubjectPublicKeyInfo для named/specified вызывает существующий `bign-valpubkey`; implicit сохраняет только структурную проверку по контракту.
- Изменённая подпись в сквозном сценарии возвращает false; ошибки managed-подписи очищают выходной буфер.
- Закрытый ключ не попадает в сообщения ошибок; значения d/mask/maskedKey не логируются.
- Временные раскрытые ключи находятся в stackalloc и затираются в `finally` на успешном и исключительном путях.
- Асинхронность, брокеры, повторная доставка, DLQ, миграции и CancellationToken неприменимы.

## Результаты прогонов

```text
dotnet build BelTCrypto.Net.sln --nologo
PASS: 0 ошибок, 0 предупреждений

dotnet test BelTCrypto.Net.sln --no-build --nologo
PASS: 331/331, failed 0, skipped 0

dotnet test BelTCrypto.Net.sln --no-build --nologo --filter "FullyQualifiedName~Bign"
PASS: 280/280, failed 0, skipped 0
```

Добавленных QA-тестов нет. Дефектов, блокирующих приёмку, не найдено.
