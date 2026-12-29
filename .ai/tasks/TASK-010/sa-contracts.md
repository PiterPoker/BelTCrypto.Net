# TASK-010 — sa-contracts.md — СТБ 34.101.47-2017 (brng): системные контракты

## 1. Системный контекст и интеграции

- Библиотека `BelTCrypto.Core` (net10.0, без внешних зависимостей) предоставляет stateless-примитивы brng. Существующий примитив `IBelTHash` (belt-hash, 32-байтные значения, блок b=256) — единственный криптографический строительный блок; новые контракты ссылаются на него, не дублируя реализацию хэша.
- Паттерн публикации: публичные интерфейсы в `BelTCrypto.Core.Interfaces`, реализации `internal sealed`, создание только через статические фабрики `BelTCrypto.Core.Factories.*Factory.Create` (установленный проектный паттерн).
- Потребители — код внутри решения и внешние вызывающие системы; внешних сетевых интеграций, БД и брокеров нет.

## 2. Синхронные контракты API (публичные интерфейсы)

Все методы синхронные; входы — `ReadOnlySpan<byte>`, выходы — заполняемый вызывающим буфер `Span<byte>`; ключ копируется во внутренний буфер и затирается после вычисления (ничего из секретного не сохраняется между вызовами).

### 2.1. `IBrngHmac` — выработка имитовставки в режиме HMAC (раздел 6.1)

```
void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac);
bool VerifyMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac);
```
- `key` — произвольной длины (включая пустой); `data` — произвольной длины (включая пустое); `mac` — строго 32 байта (2ℓ belt-hash).
- Семантика: `ComputeMac` — HMAC по СТБ 34.101.47 п. 6.1 (ipad=0x36…, opad=0x5C…, свёртка h(K) при |K|>b=256); `VerifyMac` — константное время сравнение вычисленной имитовставки с `expectedMac` (длина `expectedMac` ≠ 32 → false, не исключение).

### 2.2. `IBrngCtr` — генерация ПСЧ в режиме счётчика (раздел 6.2)

```
void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> extraData,
              int n, Span<byte> output);
```
- `key` — строго 32 байта; `seed` — строго 32 байта; `n` ≥ 1; `output` — длина ровно 32·n.
- `extraData`: либо пустой (все Xᵢ = 0³² по умолчанию), либо длина ровно 32·n (X = X₁∥…∥Xₙ); иная длина → `ArgumentException`.
- Итерация (п. 6.2): s₀=S, r₀=S⊕1³²; Yᵢ=h(K∥sᵢ₋₁∥Xᵢ∥rᵢ₋₁); sᵢ=sᵢ₋₁+1 mod 2²⁵⁶; rᵢ=rᵢ₋₁⊕Yᵢ.
- `key`/`seed`/внутреннее r не сохраняются после возврата; выход полностью перезаписывается.

### 2.3. `IBrngHmacPrng` — генерация ПСЧ в режиме HMAC (раздел 6.3)

```
void Generate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, int n, Span<byte> output);
```
- `key`, `seed` — произвольной длины (включая пустые); `n` ≥ 1; `output` — ровно 32·n.
- Итерация (п. 6.3): r₀=HMAC(K,S); Yᵢ=HMAC(K,rᵢ₋₁∥S); rᵢ=HMAC(K,rᵢ₋₁).

### 2.4. `IOtpHotp` / `IOtpTotp`

```
// HOTP (Приложение А, otp-hotp)
string GenerateHotp(ReadOnlySpan<byte> key, ulong counter, int digits);
// TOTP (Приложение А, otp-totp): timeStepSeconds >= 1, tUnix — секунды с 01.01.1970 UTC
string GenerateTotp(ReadOnlySpan<byte> key, ulong tUnix, ulong t0, uint timeStepSeconds, int digits);
```
- `key` — произвольной длины (октетная строка 8*), непустой; `digits` ∈ {6,7,8} (HOTP/TOTP); возврат — строка из ровно `digits` десятичных цифр с ведущими нулями.
- Счётчик/отметка по модулю 2⁶⁴; TOTP: T = (tUnix − T0) / Ts при условии tUnix ≥ T0 (иначе `ArgumentException`); округление вниз.

### 2.5. `IOtpOcra`

```
string Generate(ReadOnlySpan<byte> key, in OcraDescriptor descriptor, ReadOnlySpan<byte> challenge,
                ulong? counter = null, ReadOnlySpan<byte> passwordHash = default,
                ReadOnlySpan<byte> sessionId = default, ulong? timestamp = null);
```
- Структура-описатель `OcraDescriptor` (immutable, валидируется при создании фабричным методом `OcraDescriptor.Create(string)`):
  - `Raw` — исходная строка описателя;
  - `Digits` ∈ {4..9};
  - `Flags`: `HasCounter`, `HasPasswordHash`, `HasSessionId`, `HasTimestamp`;
  - `ChallengeAlphabet` ∈ {A, N, H}; `ChallengeMaxLength` ∈ [4..64];
  - `PasswordHashName` (непустая при HasPasswordHash; допускается «HBELT»);
  - `SessionIdLength` ∈ [1..512] (при HasSessionId);
  - `TimeStepUnits` ∈ {S, M, H}; `TimeStepValue` ∈ [1..59] (S/M) или [1..48] (H).
- `challenge` Q: 4..64 октетов, все октеты в алфавите, заявленном в описателе; нарушение → `ArgumentException`.
- Обязательность: параметр подаётся ⇔ соответствующий флаг в описателе; подача параметра без флага или отсутствие при флаге → `ArgumentException`.
- Данные (п. otp-ocra): X = D∥0x00 [∥BE64(C)] ∥ Q ∥ 0^(1024−|Q|) [∥ P] [∥ S] [∥ BE64(T)]; R = otp-dt(d, HMAC(K,X)); возврат — строка из `Digits` цифр.
- Для `*-hbelt`: `Name(h)` = «HBELT»; описатель с иным именем хэша отклоняется `ArgumentException` (hspec вне скопа).

### 2.6. `IBrngOidCodec` — DER-кодек OID (Приложение Б, модуль `brng-module-v2.asn`)

```
byte[] Encode(string dottedOid);          // канонический DER OCTET STRING содержимого OID
string Decode(ReadOnlySpan<byte> der);    // обратно в dotted-строку
string DottedOf(BrngAlgorithmId id);      // 13 идентификаторов по enum
BrngAlgorithmId IdOf(string dottedOid);
```
- Enum `BrngAlgorithmId` (13 значений): HmacHspec=…11, HmacHbelt=12, BrngCtrHspec=21, BrngCtrHbelt=22, BrngCtrStb11761=23, BrngHmacHspec=31, BrngHmacHbelt=32, HotpHspec=111, HotpHbelt=112, TotpHspec=121, TotpHbelt=122, OcraHspec=131, OcraHbelt=132; корневой OID `1.2.112.0.2.0.34.101.47`.
- Декодирование неканонического DER (длинная форма при короткой, не минимальные коды) → `ArgumentException`. Неизвестный OID в `IdOf` → `ArgumentException`.
- Паттерн аналогичен существующему `IBignOidCodec`/`BignOidCodec`.

## 3. Асинхронные контракты и брокеры сообщений

Не применимо — синхронная библиотека без состояния.

## 4. Криптографические и security-контракты

- **Алгоритмы и параметры:** только `*-hbelt`-семейство; h = belt-hash (2ℓ=256, b=256). HMAC: ipad/opad из 32 октетов 0x36/0x5C; свёртка ключа при |K|>256.
- **Кодировки:** все двоичные входы/выходы — сырые октеты (Span); OTP возвращает десятичную строку фиксированной длины; счётчики C/T — big-endian 64-битные октетные строки ⟨·⟩₆₄ внутри HMAC-входов.
- **Порядок полей внутри сообщений:** фиксирован стандартом (см. 2.2–2.5) — несоблюдение ломает векторы.
- **Очистка секретов:** входной ключ и все промежуточные значения (r, t, Y) стираются `CryptographicOperations.ZeroMemory` в `finally`; поведение наблюдаемо через отсутствие сохранённого состояния (stateless).
- **Имя хэша OCRA:** «HBELT» (ASCII, заглавными), фиксированная длина 5.
- Квоты/ротация ключей (как в Net-слое belt) — вне скопа.

## 5. Логическая модель данных

- Stateless: сохраняемых сущностей нет. Единственная структура данных — immutable `OcraDescriptor` (создаётся валидацией строки описателя, далее только чтение).
- Идентификаторы алгоритмов — статический справочник `BrngAlgorithmId` ↔ dotted OID ↔ DER (13 записей + корень).

## 6. Обработка ошибок и граничные случаи

Все ошибки валидации — `ArgumentException` (либо `ArgumentOutOfRangeException`/`ArgumentNullException`) с русскоязычными сообщениями; без частичных результатов.

| Код | Условие | Исключение/результат |
|-----|---------|----------------------|
| BRNG-001 | IBrngCtr: key/seed ≠ 32 байт | ArgumentException («Ключ — 256 бит.» / «Синхропосылка — 256 бит.») |
| BRNG-002 | n < 1 | ArgumentOutOfRangeException |
| BRNG-003 | IBrngCtr: extraData не пуст и ≠ 32·n | ArgumentException |
| BRNG-004 | output.Length ≠ 32·n | ArgumentException («Неверная длина выходного буфера.») |
| BRNG-005 | OTP: digits вне множества | ArgumentException |
| BRNG-006 | OTP: пустой ключ | ArgumentException |
| BRNG-007 | TOTP: tUnix < T0 | ArgumentException |
| BRNG-008 | TOTP: timeStepSeconds = 0 | ArgumentOutOfRangeException |
| BRNG-009 | OCRA: Q вне [4,64] октетов или вне алфавита описателя | ArgumentException |
| BRNG-010 | OCRA: несоответствие параметра и флага описателя | ArgumentException |
| BRNG-011 | OCRA: |S| > 512 или ≠ длине из описателя (если задана жёстко) | ArgumentException |
| BRNG-012 | OCRA: не «HBELT» в h/p позиции описателя | ArgumentException |
| BRNG-013 | OID: неканонический DER / неизвестный OID / невалидная строка | ArgumentException (аналог OID-кодов bign) |
| BRNG-014 | VerifyMac: длина expectedMac ≠ 32 | false (не исключение) |

Граничные значения обязательны к тестам: C=0, C=2⁶⁴−1; T=0; Q=4/64; ключи HMAC 0/1/31/32/33/256/257 байт; n=1; R с ведущими нулями (R < 10^(d−1)).

## 7. Матрица трассируемости

| AC | Контракты | Правила ошибок |
|----|-----------|----------------|
| AC-1 (векторы hmac-hbelt) | IBrngHmac.ComputeMac | — |
| AC-2 (векторы brng-ctr-hbelt, пошагово=одноразово) | IBrngCtr.Generate | BRNG-001…004 |
| AC-3 (векторы brng-hmac-hbelt) | IBrngHmacPrng.Generate | BRNG-002, BRNG-004 |
| AC-4 (векторы hotp) | IOtpHotp.GenerateHotp | BRNG-005, BRNG-006 |
| AC-5 (векторы totp, T₀=0, Ts=60) | IOtpTotp.GenerateTotp | BRNG-005…008 |
| AC-6 (векторы ocra по Поправке) | IOtpOcra.Generate + OcraDescriptor.Create | BRNG-005, BRNG-009…012 |
| AC-7 (DER OID 13 шт., каноничность) | IBrngOidCodec + BrngAlgorithmId | BRNG-013 |
| AC-8 (валидация RU-сообщения) | все контракты | BRNG-001…013 |
| AC-9 (детерминизм, пошагово=одноразово) | IBrngCtr/IBrngHmacPrng | — |
| AC-10 (build/test зелёные) | вся поставка | — |

## 8. Блокеры / Неоднозначности

- В тексте HMAC шаг 2 перезаписывает Y шагом 3 — зафиксировано буквальное прочтение (двойное хэширование), подтверждается эталонными векторами Приложения Б.
- Поведение OCRA при |S| < длины из описателя: принято правило «длина S должна точно совпадать с s из описателя» (описатель задаёт формат); отражено в BRNG-011.
- Уточнение по эталону (bee2 `botp.c`) после разработки: паддинг запроса в данных OCRA — `0^{1024−|Q|}` бит, т.е. дополнение Q нулями до **128 октетов** (не 1024 октетов); верхняя граница |Q| не ограничивается q из описателя (векторы используют |Q|=16 при QN08, взаимная аутентификация), действует только диапазон [4,64] из стандарта. Реализация и тесты приведены в соответствие; AC-6 выполняется.
- Формат `ocra-hspec`/`hotp-hspec` и т.п. (`hspec`-варианты) не реализуется — только OID-регистрация (согласовано в concept.md).
