# TASK-008 — Интеграция в решение: интерфейсы, фабрики, слой Net, ASN.1, тесты, документация

## Цель
Встроить реализованные механизмы bign в структуру решения BelTCrypto.Net:
1. Интерфейсы в `BelTCrypto.Core/Interfaces/` (например, IBignSignature, IBignKeyTransport, IBignKeyPair, IBignDomainParameters) со ссылками на пункты стандарта.
2. Фабрики в `BelTCrypto.Core/Factories/` (BelTBignFactory и др., статический Create -> интерфейс).
3. Слой `BelTCrypto.Net`: защищённое хранение закрытых ключей bign (стиль SecureCryptoKey: XOR-маска в pinned-массивах, stackalloc + ZeroMemory), фабрики ключей.
4. ASN.1-кодирование (Прил. Д): AlgorithmIdentifier, ECParameters/DomainParameters, SubjectPublicKeyInfo, SignatureValue — DER-кодирование/декодирование.
5. Полный набор тестов NUnit по эталонам Прил. Г (Г.1–Г.7 для основного набора, Г.8–Г.10 если реализован TASK-007).
6. Обновление README: раздел о bign, примеры использования.

## Ожидаемый результат и бизнес-ценность
bign становится полноправным гражданином решения, доступным через те же фабрики и интерфейсы, что и belt. Пользователи библиотеки получают документированный высокоуровневый API.

## Ограничения и вне скопа
- Не добавляются внешние зависимости (ASN.1 пишется вручную, по конвенции проекта — только BCL).
- Не включает публикацию NuGet, CI/CD (нет в проекте).

## Зависимости
- Входящие: TASK-005 и TASK-006 (код механизмов); TASK-007 — опционально.
- Завершает эпик TASK-001.

## Тестирование
- Интеграционные тесты через фабрики (стиль BelTEcbCryptoServiceIntegrationTests).
- Все эталоны Прил. Г собраны в NUnit-тестах.
- Использованы первичный TeX-текст `docs/bign-2.96/spec/95ASN.tex`, модуль `docs/bign-2.96/spec/bign-module-v2.asn` и DER-реализация `docs/bee2/src/crypto/bign/bign_params.c` как справочные источники.
- dotnet build и dotnet test полностью зелёные.
