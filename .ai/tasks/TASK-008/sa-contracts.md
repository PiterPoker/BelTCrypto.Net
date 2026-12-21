# TASK-008 — Системные контракты интеграции bign

## 1. Системный контекст и интеграции

Решение предоставляет синхронный API внутри вызывающего процесса. Core сохраняет существующие публичные интерфейсы `IBignSignatureService`, `IBignKeyTransport`, `IBignIdentitySignatureService`, `IBignKeyService`, `IBignOidCodec` и их фабрики. Net добавляет защищённое представление закрытого ключа и операции, принимающие это представление. Конкретные реализации остаются внутренними.

Новый ASN.1-API покрывает типы Приложения Д СТБ 34.101.45-2013: `AlgorithmIdentifier`, `DomainParameters` (`specified`, `named`, `implicit`), `SubjectPublicKeyInfo`, `Signature`, `SignatureValue`, `IdSignatureValue`. Дополнительно предоставляется кодирование и декодирование токена `bign-keytransport` как `OCTET STRING` для `encryptedKey`.

Сетевые протоколы, аутентификация пользователей, хранение сертификатов, PKCS#8, CMS, запросы сертификатов, внешние хэш-алгоритмы и инфраструктура доверенной стороны не добавляются. SLA и пропускная способность не регламентируются.

Обозначения:

- `l ∈ {128,192,256}` — уровень стойкости;
- `n = 2l/8 = parameters.OperandBytes ∈ {32,48,64}` — длина операнда;
- все элементы поля, координаты и личные ключи в обычном API — little-endian;
- ASN.1 INTEGER — каноническое big-endian представление по DER, преобразование порядка байтов выполняется кодеком;
- OID в моделях — каноническая точечная строка; на границе DER — полный TLV OBJECT IDENTIFIER.

## 2. Синхронные контракты API

### 2.1 Существующие фабрики Core

Следующие фабрики остаются обязательными публичными точками доступа и возвращают перечисленные интерфейсы:

- `BignSignatureServiceFactory.Create()` / `Create(BignRandomFillHandler)` → `IBignSignatureService`;
- `BignKeyTransportFactory.Create()` / `Create(BignRandomFillHandler)` → `IBignKeyTransport`;
- `BignIdentitySignatureServiceFactory.Create()` / `Create(BignRandomFillHandler)` → `IBignIdentitySignatureService`;
- `BignKeyServiceFactory.Create()` / `Create(BignRandomFillHandler)` → `IBignKeyService`;
- `BignOidCodecFactory.Create()` → `IBignOidCodec`.

Их сигнатуры и правила ошибок не изменяются. Дополнительные обобщённые фасады не требуются.

### 2.2 Защищённый закрытый ключ Net

`ISecureBignPrivateKey : IDisposable`:

- `Guid Id { get; }` — непустой идентификатор экземпляра;
- `BignCurveParameters Parameters { get; }` — неизменяемые параметры кривой;
- `int KeyLength { get; }` — ровно `Parameters.OperandBytes`;
- `void UseKey(Action<ReadOnlySpan<byte>> operation)` — передаёт временную копию закрытого ключа только внутри обратного вызова;
- `void UnmaskInto(Span<byte> destination)` — заполняет буфер ровно `KeyLength`; вызывающий код обязан очистить его после использования.

`SecureBignPrivateKeyFactory.Create(BignCurveParameters parameters, ReadOnlySpan<byte> privateKey, Guid? id = null) -> ISecureBignPrivateKey`.

Правила:

- `parameters` и `operation` обязательны; `privateKey` имеет ровно n байт;
- при создании проверяется `1 <= d < q`;
- отсутствие `id` создаёт новый Guid; явный `Guid.Empty` отклоняется;
- `Parameters` доступны после `Dispose`, поскольку не секретны;
- `UseKey` и `UnmaskInto` после `Dispose` выбрасывают `ObjectDisposedException`;
- повторный `Dispose` безопасен;
- обратный вызов выполняется один раз; его исключение пробрасывается без замены, временная копия очищается в `finally`.

### 2.3 Операции Net с защищённым ключом

`IManagedBignSignatureProvider`:

- `void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> additionalData, Span<byte> signature)`;
- `void SignHashDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> hashOidDer, ReadOnlySpan<byte> hashValue, ReadOnlySpan<byte> additionalData, Span<byte> signature)`.

`IManagedBignIdentitySignatureProvider`:

- `void SignDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> id, ReadOnlySpan<byte> message, ReadOnlySpan<byte> additionalData, Span<byte> signature)`;
- `void SignHashDeterministic(ISecureBignPrivateKey key, ReadOnlySpan<byte> hashOidDer, ReadOnlySpan<byte> idHash, ReadOnlySpan<byte> messageHash, ReadOnlySpan<byte> additionalData, Span<byte> signature)`.

`IManagedBignKeyTransportProvider`:

- `bool TryUnwrap(ISecureBignPrivateKey key, ReadOnlySpan<byte> token, ReadOnlySpan<byte> header, Span<byte> unwrappedKey)`.

Создание — через `ManagedBignProviderFactory.CreateSignature()`, `CreateIdentitySignature()`, `CreateKeyTransport()` соответственно. Провайдеры используют `key.Parameters`, не принимают отдельные параметры кривой и не сохраняют раскрытый ключ между вызовами. Длины, доменные проверки и криптографический результат наследуются от Core. Случайные операции сознательно не дублируются: детерминированные перегрузки обеспечивают проверяемую эквивалентность, а Core остаётся доступен для случайного режима.

### 2.4 Модель AlgorithmIdentifier

`BignAlgorithmIdentifier`:

- `string AlgorithmOid { get; }` — обязательная непустая точечная строка;
- `BignAlgorithmParameters Parameters { get; }` — обязательный вариант параметров.

`BignAlgorithmParameters` — закрытая модель одного из вариантов:

- отсутствующие параметры;
- `NULL`;
- OID хэш-функции;
- `BignDomainParameters`.

Допустимые сочетания:

| AlgorithmOid | Parameters |
|---|---|
| `1.2.112.0.2.0.34.101.45.11` bign-with-hspec | OID(h), обязателен |
| `1.2.112.0.2.0.34.101.45.12` bign-with-hbelt | NULL, обязателен |
| `1.2.112.0.2.0.34.101.45.41` bign-keytransport | NULL, обязателен |
| `1.2.112.0.2.0.34.101.45.71` bign-ibs-with-hspec | OID(h), обязателен |
| `1.2.112.0.2.0.34.101.45.72` bign-ibs-with-hbelt | NULL, обязателен |
| `1.2.112.0.2.0.34.101.45.2.1` bign-pubkey | DomainParameters, обязателен |

Прочие алгоритмы и сочетания отклоняются. Для hbelt/keytransport отсутствующие параметры не эквивалентны NULL.

`IBignAlgorithmIdentifierCodec`:

- `byte[] Encode(BignAlgorithmIdentifier value)`;
- `BignAlgorithmIdentifier Decode(ReadOnlySpan<byte> der)`.

### 2.5 Модель DomainParameters

`BignDomainParameters` — ровно один вариант:

1. `Specified`: `BignCurveParameters Parameters`, не null;
2. `Named`: строка OID именованной кривой;
3. `Implicit`: внешние параметры, дополнительных полей нет.

Для `Specified` отображение:

- `version = 1`;
- `fieldID.fieldType = 1.2.112.0.2.0.34.101.45.4.1`;
- `fieldID.parameters = INTEGER(P)`;
- `curve.a = OCTET STRING(A)`, `curve.b = OCTET STRING(B)`;
- `curve.seed = BIT STRING(Seed)`, 64 значащих бита, unused bits = 0;
- `base = OCTET STRING(Gy)`; `Gx` в DER не передаётся и при декодировании восстанавливается как n нулевых байтов;
- `order = INTEGER(Q)`;
- `cofactor` кодируется как INTEGER, если `Cofactor != 1`; значение 1 опускается.

Для `Named` поддерживаются только:

- `1.2.112.0.2.0.34.101.45.3.1` — curve256v1;
- `1.2.112.0.2.0.34.101.45.3.2` — curve384v1;
- `1.2.112.0.2.0.34.101.45.3.3` — curve512v1.

`Implicit` является допустимым самостоятельным вариантом DER, но для операции, требующей конкретную кривую, вызывающий код обязан получить параметры из внешнего источника.

`IBignDomainParametersCodec`:

- `byte[] Encode(BignDomainParameters value)`;
- `BignDomainParameters Decode(ReadOnlySpan<byte> der)`.

### 2.6 SubjectPublicKeyInfo

`BignSubjectPublicKeyInfo`:

- `BignDomainParameters Parameters { get; }`, не null;
- `byte[] PublicKey { get; }`, защитно копируемый массив длины `2n`.

Алгоритм в DER всегда `bign-pubkey`, отдельное поле алгоритма модель не дублирует. Для `Specified` n определяется параметрами; для `Named` — OID кривой. Для `Implicit` декодирование допускает ключ длины 64, 96 или 128 байтов, но без внешних параметров математическая проверка не выполняется.

`IBignSubjectPublicKeyInfoCodec`:

- `byte[] Encode(BignSubjectPublicKeyInfo value)`;
- `BignSubjectPublicKeyInfo Decode(ReadOnlySpan<byte> der)`.

`subjectPublicKey` — BIT STRING с unused bits = 0 и длиной 512, 768 или 1024 бита. Кодек проверяет структуру и согласованность длин; полное `bign-valpubkey` для `Specified`/`Named` выполняется при декодировании, невалидная точка отклоняется как `ASN-015`.

### 2.7 Подписи и токен

`IBignSignatureValueCodec`:

- `byte[] EncodeSignature(ReadOnlySpan<byte> signature)` → BIT STRING;
- `byte[] DecodeSignature(ReadOnlySpan<byte> der)` → обычные байты `S0 || S1`;
- `byte[] EncodeSignatureValue(ReadOnlySpan<byte> signature)` → OCTET STRING;
- `byte[] DecodeSignatureValue(ReadOnlySpan<byte> der)` → обычные байты `S0 || S1`;
- `byte[] EncodeIdSignatureValue(ReadOnlySpan<byte> signature)` → OCTET STRING;
- `byte[] DecodeIdSignatureValue(ReadOnlySpan<byte> der)` → байты `S || R`.

Обычная подпись имеет ровно 48, 72 или 96 байтов; ИЭЦП с открытым ключом — 112, 168 или 224 байтов. BIT STRING имеет unused bits = 0.

`IBignKeyTokenCodec`:

- `byte[] Encode(ReadOnlySpan<byte> token)` → OCTET STRING;
- `byte[] Decode(ReadOnlySpan<byte> der)` → байты токена.

Токен имеет длину не менее 32 байтов и кратную 8; конкретная согласованность с длиной транспортируемого ключа проверяется при разборе транспорта.

### 2.8 Общая фабрика ASN.1

`BignAsn1CodecFactory` предоставляет статические методы:

- `CreateAlgorithmIdentifier()` → `IBignAlgorithmIdentifierCodec`;
- `CreateDomainParameters()` → `IBignDomainParametersCodec`;
- `CreateSubjectPublicKeyInfo()` → `IBignSubjectPublicKeyInfoCodec`;
- `CreateSignatureValue()` → `IBignSignatureValueCodec`;
- `CreateKeyToken()` → `IBignKeyTokenCodec`.

Все `Encode` возвращают новый массив с одним полным DER TLV. Все `Decode` принимают ровно один полный объект без trailing bytes и возвращают независимые модели/массивы.

## 3. Асинхронные контракты

Асинхронные события, брокеры, заголовки, повторная доставка, идемпотентность сообщений и DLQ не используются. Повторное кодирование одной неизменной модели побитово детерминировано.

## 4. Криптографические и security-контракты

- Закрытый ключ хранится как `maskedKey[i] = privateKey[i] XOR mask[i]` в двух pinned-массивах длины n; маска создаётся криптографическим генератором случайных чисел.
- Раскрытая копия создаётся только в stackalloc-буфере длины n и очищается `CryptographicOperations.ZeroMemory` в `finally`.
- `Dispose` очищает оба pinned-массива. Объект не имеет финализатора как замены явному `Dispose`.
- Net-провайдер вызывает Core внутри `UseKey`; после возврата или исключения раскрытый ключ недоступен.
- Проверка подписи возвращает `false` для криптографического несоответствия; структурные ошибки DER являются исключениями.
- Base64, Base64Url и Hex в ASN.1-контракт не входят: граница API — DER byte[]/ReadOnlySpan<byte>.
- Ключевые идентификаторы, ротация и квоты bign не вводятся: долгоживущие bign-ключи не являются сессионными belt-ключами.

## 5. Логическая модель данных и состояния

`ISecureBignPrivateKey` имеет состояния `Active` и `Disposed` с однонаправленным переходом. Все модели ASN.1 неизменяемы после создания; массивы защитно копируются. `BignCurveParameters` остаётся существующей неизменяемой моделью.

Кодек не сохраняет состояние между вызовами и потокобезопасен. Декодирование атомарно: модель возвращается только после полной проверки всех полей и отсутствия trailing bytes. Ошибка не возвращает частичную модель.

DER INTEGER для p/q/cofactor должен быть положительным, минимальным big-endian и при необходимости содержать ведущий нулевой октет для снятия знакового бита. Отрицательные, нулевые p/q и нулевой cofactor отклоняются. При декодировании p/q должны помещаться в n байтов little-endian с нулевым дополнением слева по старшим разрядам; значения, требующие более n байтов, отклоняются.

## 6. Обработка ошибок и граничные случаи

Ошибки аргументов — `ArgumentNullException`, `ArgumentException` или `ArgumentOutOfRangeException`; использование освобождённого ключа — `ObjectDisposedException`; криптографический отказ проверки — `false`. Код включается в сообщение исключения.

| Код | Условие | Результат |
|---|---|---|
| BKEY-001 | parameters == null | ArgumentNullException |
| BKEY-002 | длина d != n | ArgumentException |
| BKEY-003 | d = 0 или d >= q | ArgumentException |
| BKEY-004 | operation == null | ArgumentNullException |
| BKEY-005 | destination.Length != n | ArgumentException |
| BKEY-006 | Guid.Empty | ArgumentException |
| BKEY-007 | ключ уже освобождён | ObjectDisposedException |
| ASN-001 | входная модель или обязательная строка null | ArgumentNullException |
| ASN-002 | пустой/усечённый TLV, trailing bytes, неверная длина | ArgumentException |
| ASN-003 | неожиданный тег или число элементов SEQUENCE | ArgumentException |
| ASN-004 | неканоническая длина, INTEGER, OID или BIT STRING | ArgumentException |
| ASN-005 | отсутствует обязательный параметр или присутствует запрещённый | ArgumentException |
| ASN-006 | неизвестный/неподдерживаемый OID алгоритма | ArgumentException |
| ASN-007 | несовместимые алгоритм и вариант параметров | ArgumentException |
| ASN-008 | неизвестный OID именованной кривой | ArgumentException |
| ASN-009 | version != 1, неверный fieldType, нулевой/отрицательный p/q | ArgumentException |
| ASN-010 | длина a/b/base/p/q не соответствует 32/48/64 и выбранному n | ArgumentException |
| ASN-011 | seed != 64 бита или unused bits != 0 | ArgumentException |
| ASN-012 | cofactor = 0 либо выходит за поддерживаемый byte | ArgumentException |
| ASN-013 | неверная длина PublicKey/Signature/IdSignatureValue | ArgumentException |
| ASN-014 | неверная длина токена | ArgumentException |
| ASN-015 | открытый ключ не прошёл bign-valpubkey | ArgumentException |
| ASN-016 | значение p/q не помещается в n байтов | ArgumentException |

`NULL` должен иметь нулевую длину. BIT STRING не может быть пустым и должен содержать октет unused bits; для всех типов задачи unused bits равен нулю. Неопределённая длина, составные OCTET/BIT STRING, неминимальная длинная форма и long-form для длины < 128 запрещены.

## 7. Матрица трассируемости

| AC | Контракты и проверки |
|---|---|
| AC-1 | §2.1, §2.8: фабрики → интерфейсы |
| AC-2 | §2.1, §2.3: сохранённые Core API и managed-провайдеры |
| AC-3 | §2.1, §2.3: IBS Core и managed-провайдер |
| AC-4 | §2.2, §4, BKEY-001…003/006 |
| AC-5 | §2.2, §4, §5, BKEY-007 |
| AC-6 | §2.2, §4: `UseKey`/`finally` |
| AC-7 | §2.3: детерминированные managed-операции и TryUnwrap |
| AC-8 | §2.4: AlgorithmIdentifier и таблица сочетаний |
| AC-9 | §2.5: три варианта DomainParameters и ECParameters |
| AC-10 | §2.6: SubjectPublicKeyInfo |
| AC-11 | §2.7: Signature, SignatureValue, IdSignatureValue |
| AC-12 | §2.8, §6: строгий DER и ASN-002…004 |
| AC-13 | §2.4–2.6, ASN-005…009 |
| AC-14 | §2.1–2.8: публичные API для Г.1–Г.10 |
| AC-15 | §4, §6: false для подписи, ASN-015 для ключа, строгий DER |
| AC-16 | Все контракты; полный build/test без регрессий |
| AC-17 | §2.1–2.8 как обязательный предмет README |
| AC-18 | §1: только существующая платформа и проекты |

## 8. Блокеры и неоднозначности

Блокеров нет. `implicit` поддерживается как формат переноса ссылки на внешние параметры, но не как самостоятельный источник параметров для криптографической операции. `ECPrivateKey` и PKCS#8 не добавляются, поскольку соответствующий раздел Приложения Д закомментирован, а защищённое хранение реализуется отдельным Net-контрактом.

## Источники

- `docs/bign-2.96/spec/95ASN.tex`, Д.1–Д.10.
- `docs/bign-2.96/spec/bign-module-v2.asn`.
- `docs/bee2/src/crypto/bign/bign_params.c` — справочная DER-обработка параметров.
- Существующие контракты Core/Net и `sa-contracts.md` TASK-005.
