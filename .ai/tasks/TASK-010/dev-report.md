# TASK-010 — dev-report.md — Поток A (brng: HMAC, PRNG-CTR, PRNG-HMAC)

## Сводка изменений

Реализованы три алгоритма СТБ 34.101.47-2017 (семейство *-hbelt, h = belt-hash) в `BelTCrypto.Core` по архитектурному плану: выработка имитовставки HMAC (п. 6.1), генерация ПСЧ в режиме счётчика (п. 6.2) и в режиме HMAC (п. 6.3). Все эталонные векторы Приложения Б (таблицы Table.HMAC — 3 вектора, Table.PRNG-CTR1, Table.PRNG-HMAC) воспроизводятся побайтово.

## Созданные файлы

- `BelTCrypto.Core/Interfaces/IBrngHmac.cs`, `IBrngCtr.cs`, `IBrngHmacPrng.cs` — публичные контракты (точные сигнатуры из sa-contracts.md разд. 2.1–2.3).
- `BelTCrypto.Core/BrngHmac.cs` — `internal sealed`; свёртка ключа h(K) при |K|>256, ipad/opad 0x36/0x5C×32, вход хэша собирается в непрерывный буфер (stackalloc ≤ 2048, иначе ArrayPool), `ZeroMemory` в `finally`; `VerifyMac` — `FixedTimeEquals`, длина ≠ 32 → false (BRNG-014).
- `BelTCrypto.Core/BrngCtr.cs` — `internal sealed`; key/seed строго 32 байта, extraData пустой или 32·n; s инкрементируется как 256-битное little-endian слово (перенос по байтам, переполнение сбрасывается по модулю 2²⁵⁶), r = S⊕1³², Yᵢ = h(K‖s‖Xᵢ‖r), r ⊕= Yᵢ; s/r/input в stackalloc с очисткой.
- `BelTCrypto.Core/BrngHmacPrng.cs` — `internal sealed`; зависит от `IBrngHmac` (инъекция через конструктор); r₀ = HMAC(K,S), Yᵢ = HMAC(K,r‖S), r = HMAC(K,r); буфер r‖S — один stackalloc/pooled на вызов (CA2014 учтён).
- `BelTCrypto.Core/Factories/BrngHmacFactory.cs`, `BrngCtrFactory.cs`, `BrngHmacPrngFactory.cs` — `public static`, граф собирается вручную: `new BelTHash(new BelTCompressor(new BelTBlock()))`.
- `BelTCrypto.Tests/BrngHmacTests.cs`, `BrngCtrTests.cs`, `BrngHmacPrngTests.cs` — NUnit, эталонные векторы побайтово, граничные случаи, валидация.

## Соблюдение стандартов

- Крипто-гигиена: секретные промежуточные буферы (t, ipad/opad-копии, r, s, Y, pooled-буферы) затираются `CryptographicOperations.ZeroMemory` в `finally`; stateless, ключ между вызовами не сохраняется. Осторожность: в `BrngHmac.ComputeMac` выход mac записывается только после полного копирования ключа и данных во внутренние буферы, поэтому перекрытие входа и выхода (например `ComputeMac(key, r, r)` в PRNG-HMAC) безопасно.
- Low-allocation: горячие пути — stackalloc/ArrayPool, без аллокаций в куче при коротких входах.
- Валидация: `ArgumentException`/`ArgumentOutOfRangeException` с русскоязычными сообщениями (BRNG-001…004, 014).
- XML-doc — русский, со ссылками на пункты стандарта.

## Результаты сборки и тестов

- `dotnet build` — 0 ошибок, 0 предупреждений (единственное предупреждение CS0067 в `BelTEcbCryptoService.cs` — предсуществующее, не из потока A).
- `dotnet test` — **пройдено 369, не пройдено 0, пропущено 0** (180 существующих сохранены + новые тесты потока A).

## Заметки для QA

- AC-9: единственный API — одноразовый `Generate`; эквивалентность «пошагово = одноразово» верифицируется эталонными векторами n=3 (вычисленными в стандарте пошагово) плюс тестами согласованности сегментов: для обоих PRNG-режимов первое слово генерации n=1 совпадает с первым словом n=3, и повторные вызовы детерминированы. Тест «отдельные вызовы n=1 воспроизводят Y₂/Y₃» невозможен by design: одноразовый вызов всегда рестартует состояние (s=S либо r₀=HMAC(K,S)).
- Граничные значения покрыты: ключи HMAC 0/1/31/32/33/256/257 байт, пустое сообщение, длинные данные (путь ArrayPool, 4096 байт), n=1, n=0 (BRNG-002), extraData по умолчанию = явные нули, переполнение счётчика s (seed = 0xFF…, n=2) — перенос по модулю 2²⁵⁶ без исключений.
- Файлы потоков B (OTP) и C (OID) не затрагивались.
