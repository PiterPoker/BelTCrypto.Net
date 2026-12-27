# TASK-010 — qa-report.md — Верификация СТБ 34.101.47-2017 (brng)

Дата: 2026-12-27. Верификатор: qa. Источники истины: `docs/brng/spec/` (приоритет), `docs/bee2` (вторичный).

## 1. Итоговый вердикт

**PASS** — все 10 Acceptance Criteria подтверждены, дефектов реализации не найдено. Добавлен 1 тест на граничный случай (ведущие нули пароля), не добавленный разработчиком.

## 2. Матрица проверки критериев приёмки

| AC | Статус | Доказательства |
|----|--------|----------------|
| AC-1 (HMAC ×3, ключи 29/32/39) | PASS | Тесты `BrngHmacTests.Hmac_TableHMAC_Key29/Key32/Key39` зелёные; векторы Y (D4828E63…, 41FFE864…, 7D01B84D…) сверены посимвольно с `docs/brng/spec/93Test.tex` (Table.HMAC) независимо от тестов. Реализация `BrngHmac.cs` соответствует п. 6.1: свёртка h(K) при |K|>256, ipad/opad 0x36/0x5C, двойное хэширование (шаг 2 → шаг 3). |
| AC-2 (brng-ctr-hbelt, n=3) | PASS | `BrngCtrTests.Ctr_TablePRNG_CTR1_StandardVector`; Y (1F66B5B8…/4C0E74B2…/0F51D913…) сверен посимвольно с Table.PRNG-CTR1. Пошаговая логика `BrngCtr.cs:48-81` проверена против п. 6.2: r = S⊕1³², Yᵢ = h(K‖s‖Xᵢ‖r), s+1 как LE-256 с переносом, r ⊕= Yᵢ. |
| AC-3 (brng-hmac-hbelt, n=3) | PASS | `BrngHmacPrngTests.HmacPrng_TablePRNG_HMAC_StandardVector`; Y (AF907A0E…/695C6B96…/648077CC…) сверен посимвольно с Table.PRNG-HMAC. Итерация п. 6.3 (r₀=HMAC(K,S), Yᵢ=HMAC(K,r‖S), r=HMAC(K,r)) — `BrngHmacPrng.cs:45-58`. |
| AC-4 (HOTP ×3) | PASS | `OtpHotpTests` векторы C=BE32971343FC9A48…4A → 21157984/17877985/26078636, совпадают с Table.HOTP. otp-dt (`OtpTruncation.cs`): t = Y₃₁ mod 16, r = BE32, маска 0x7FFFFFFF, mod 10^d, формат Dd с ведущими нулями. |
| AC-5 (TOTP ×3) | PASS | `OtpTotpTests`: t=1449165288/…300/…419, T₀=0, Ts=60 → 97660664/94431522/55973851, совпадают с Table.TOTP; округление вниз проверено отдельным тестом. |
| AC-6 (OCRA ×3, Поправка) | PASS | `OtpOcraTests.Generate_Vector1/2/3` → 85199085/89873725/21318915 (значения из `93Test.tex` уже исправленные; напечатанные в первой редакции 77614623/99509664/75687625 в эталоне отсутствуют). Сборка X = D‖00‖BE64(C)‖Q‖0^(128−|Q|)‖P‖S‖BE64(T) — `OtpOcra.cs:36-69`, паддинг до 128 октетов (1024 бит) подтверждён эталоном bee2. Q/P/S/K совпадают с Table.OCRA посимвольно. |
| AC-7 (13 OID, DER) | PASS | `BrngOidCodecTests`: все 13 OID из `brng-module-v2.asn` (11,12,21,22,23,31,32,111,112,121,122,131,132) round-trip Encode/Decode; ручные эталоны DER корня (06 08 2A 70 00 02 00 22 65 2F) и .111. |
| AC-8 (валидация, RU-сообщения) | PASS | Покрыты BRNG-001…014: длины ключа/синхропосылки CTR, n=0, extraData, выход, digits, пустой ключ, tUnix<T0, Ts=0, Q 4..64 и алфавит, параметр↔флаг, |S|≠s из описателя, не-HBELT, неканонический DER/неизвестный OID (с префиксом «BRNG-013»), VerifyMac длина ≠32 → false. Сообщения исключений — русские. |
| AC-9 (детерминизм, пошагово=одноразово) | PASS | Тесты согласованности сегментов: первое слово n=1 ≡ первому слову n=3 (оба PRNG); повторные вызовы детерминированы. Ограничение (одноразовый вызов всегда рестартует состояние) зафиксировано в dev-report и контрактах — единственный API одноразовый, что согласовано с sa-contracts. |
| AC-10 (build/test зелёные) | PASS | `dotnet build` — 0 ошибок, 0 предупреждений. `dotnet test` — **431/431 зелёные, 0 пропущено** (430 разработчика + 1 добавлен qa). |

## 3. Проверка контрактов, криптографии и криптогигиены

- **Контракты:** сигнатуры `IBrngHmac`/`IBrngCtr`/`IBrngHmacPrng`/`IOtpHotp`/`IOtpTotp`/`IOtpOcra`/`IBrngOidCodec` и `OcraDescriptor.Create` соответствуют sa-contracts разд. 2. Публикация через фабрики (`BrngHmacFactory`, `BrngCtrFactory`, `BrngHmacPrngFactory`, `OtpHotpFactory`, `OtpTotpFactory`, `OtpOcraFactory`, `BrngOidFactory`), реализации `internal sealed`. Граф зависимостей: OTP/PRNG-HMAC → `IBrngHmac` → `IBelTHash` (belt-hash единственный примитив), дублирования хэша нет.
- **Криптогигиена:** `ZeroMemory` в `finally` для всех секретных буферов (t/ti/to/y в HMAC; s/r/input в CTR; r и r‖S в PRNG-HMAC; w/y в HOTP/TOTP; x/y в OCRA, включая heap-путь). `VerifyMac` — `FixedTimeEquals`, длина ≠ 32 → false без исключения (BRNG-014). Stateless: состояния ключа между вызовами нет (входы копируются во внутренние буферы).
- **Осторожность с перекрытием буферов:** `BrngHmac.ComputeMac` полностью копирует вход во внутренние буферы до записи mac, поэтому вызов `ComputeMac(key, r, r)` в PRNG-HMAC безопасен.
- **Low-allocation:** stackalloc до 2048 байт, далее ArrayPool с обязательным занулением перед возвратом.

## 4. Результаты прогона

- `dotnet build` — успешно, 0 ошибок, 0 предупреждений.
- `dotnet test` — пройдено 431, не пройдено 0, пропущено 0 (длительность ~5 с).
- Добавлено qa: `OtpHotpTests.GenerateHotp_ValueBelowLeadingDigit_PadsWithLeadingZeros` — граничный случай R < 10^(d−1) (ведущие нули), обязательный sa-contracts разд. 6; перебором найден счётчик с паролем «0xxxxxxx», формат и длина проверены. Тест зелёный.

## 5. Граничные случаи (ba-spec разд. 6) — покрытие тестами

C=0 и C=2⁶⁴−1 (HOTP); T=0 (`GenerateTotp_MarkZeroWindow`); ведущие нули — добавлено qa (см. выше); Q=4 и Q=64 (`Generate_ChallengeMinAndMaxLength`); отсутствие всех необязательных параметров OCRA (`Generate_MinimalDescriptorWithoutOptionalParams`); ключи HMAC 0/1/31/32/33/256/257 и PRNG-HMAC 0/1/31/32/33/127/257; n=1; переполнение s по модулю 2²⁵⁶ (`Ctr_CounterOverflow_WrapsModulo2Pow256`); пустое сообщение HMAC; длинные данные (ArrayPool-путь, 4096 байт); негативные сценарии валидации — все покрыты.

## 6. Найденные дефекты

Значимых дефектов нет. Замечание (minor, устранено qa): отсутствовал тест на фактическое появление ведущих нулей в пароле — добавлен, prod-код не менялся.

## 7. Соответствие стилю проекта

Русские XML-doc со ссылками на пункты стандарта (п. 6.1.4, п. 6.2.4, Приложение А otp-dt/otp-hotp/otp-totp/otp-ocra, Приложение Б модуля АСН.1); именование `Brng*`/`Otp*`; интерфейсы `I*` в `Interfaces/`, фабрики `*Factory.Create` в `Factories/`. `OcraDescriptor` — immutable, создание через валидирующий `Create`. `BrngAlgorithmId` — 13 значений согласно enum-контракту.

## 8. Рекомендация

Handover: `qa -> pm` (шаг 6). Задача готова к финальному принятию.
