# TASK-010 — summary.md — Реализация СТБ 34.101.47-2017 (brng)

## Реализовано

- Полная реализация ядра стандарта brng в `BelTCrypto.Core`: `brng-hmac` (HMAC на belt-hash, свёртка длинного ключа), `brng-ctr` (генерация ПСЧ в режиме счётчика с дополнительными данными), `brng-hmac`-режим (генерация ПСЧ на HMAC, ключи/синхропосылки произвольной длины).
- Одноразовые пароли Приложения А: `hotp-hbelt`, `totp-hbelt`, `ocra-hbelt` с immutable `OcraDescriptor` (парсинг и валидация строкового описателя); общий внутренний `otp-dt`.
- ASN.1 DER-кодек идентификаторов: все 13 OID модуля `brng-module-v2.asn` + `BrngAlgorithmId`, каноничный DER (reuse примитива `BignOidCodec`).
- Эталонные тесты Приложения Б: все векторы побайтово, включая OCRA по Поправке (85199085 / 89873725 / 21318915); граничные случаи (C=0, C=2⁶⁴−1, T=0, Q=4/64, ключи 0…257 байт, переполнение счётчика, ведущие нули пароля).
- QA PASS по AC-1…AC-10; повторный независимый прогон: build 0 ошибок, **431/431** тестов зелёные (было 180 до задачи).

## Изменённые модули и файлы

- Новые (Core): `BrngHmac.cs`, `BrngCtr.cs`, `BrngHmacPrng.cs`, `OtpHotp.cs`, `OtpTotp.cs`, `OtpOcra.cs`, `OcraDescriptor.cs`, `OtpTruncation.cs`, `BrngOidCodec.cs`, `BrngAlgorithmId.cs`; интерфейсы в `Interfaces/` (IBrngHmac, IBrngCtr, IBrngHmacPrng, IOtpHotp, IOtpTotp, IOtpOcra, IBrngOidCodec); фабрики в `Factories/` (BrngHmacFactory, BrngCtrFactory, BrngHmacPrngFactory, OtpHotpFactory, OtpTotpFactory, OtpOcraFactory, BrngOidFactory).
- Новые (Tests): `BrngHmacTests.cs`, `BrngCtrTests.cs`, `BrngHmacPrngTests.cs`, `OtpHotpTests.cs`, `OtpTotpTests.cs`, `OtpOcraTests.cs`, `OcraDescriptorTests.cs`, `BrngOidCodecTests.cs`, `BrngAlgorithmIdTests.cs`.
- Существующие файлы не изменялись; новых зависимостей нет.

## Новые контракты / API

- Публичные интерфейсы `IBrngHmac`, `IBrngCtr`, `IBrngHmacPrng`, `IOtpHotp`, `IOtpTotp`, `IOtpOcra` (+ `OcraDescriptor.Create`), `IBrngOidCodec`; enum `BrngAlgorithmId` (13 значений).
- Коды ошибок BRNG-001…014 (русскоязычные ArgumentException).

## Важные выводы по источникам

- Паддинг запроса OCRA — дополнение Q нулями до **128 октетов** (`0^{1024−|Q|}` в 91OTP.tex — биты; подтверждено эталоном `docs/bee2/src/crypto/botp.c` и векторами). Верхняя граница |Q| не ограничивается q из описателя (векторы: |Q|=16 при QN08).
- Стандарт приоритетнее bee2; расхождений в реализованных механизмах не выявлено.
- В тексте HMAC шаги 2–3 реализованы буквально (двойное хэширование) — векторы сошлись.

## Известные ограничения / tech debt

- Реализовано только семейство `*-hbelt` (belt-hash); `*-hspec` — только регистрация OID; `brng-ctr-stb11761` без хэша СТБ 1176.1 не реализуется.
- Серверная логика проверки OTP (перебор s, блокировка v, окна TOTP) — вне скопа (библиотека предоставляет только генерацию).
- Предсуществующее предупреждение CS0067 в `BelTEcbCryptoService.cs` — не относится к задаче.

## Git

- Изменения не закоммичены (рабочее дерево); ветка разработки — по процессу проекта (PR из develops в master).
