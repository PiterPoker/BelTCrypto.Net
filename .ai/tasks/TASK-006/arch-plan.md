# TASK-006 — Архитектурный план bign-keytransport

## 1. Компоненты

Изменяются только Core и Tests; SDK .csproj автоматически включает новые файлы. DI и Net не затрагиваются.

`IBignKeyTransport` — публичный контракт Wrap/TryUnwrap. Внутренний `BignKeyTransport` получает `IBignKeyService`, `IBelTKwp` и `BignRandomFillHandler`; `BignKeyTransportFactory` предоставляет создание по умолчанию и с тестовым источником. Контекст кривой строится через `BignCurveContext`, операции поля — через существующий `IBignField`.

## 2. Хранилище

Отсутствует; миграции и конфигурация не нужны.

## 3. Конкурентность

Сервис stateless, временные буферы локальны. Параллельные вызовы безопасны при раздельных выходных Span.

## 4. Криптография и секреты

- Wrap: проверить размеры/Q, получить k отбраковкой (1024 попытки), вычислить kQ для theta и kG для x_R, вызвать `IBelTKwp.Protect` в token[n..].
- TryUnwrap: очищать key при любом отказе; проверить длины/d/x_R; вычислить rhs операциями F_p, sqrt и проверить `y^2==rhs`; вычислить dR и theta; вызвать Unprotect.
- theta — rx[..32]. Для R=O или вычислительной ошибки вернуть false/очистить.
- k, theta и копии d размещать в stackalloc и затирать в finally. X не копировать без необходимости. Не журналировать секреты.
- Отклонять пересекающиеся входные/выходные буферы до операции.

## 5. Последовательный workstream

1. `BelTCrypto.Core/Interfaces/IBignKeyTransport.cs` — API и русская XML-документация п. 7.2.
2. `BelTCrypto.Core/BignKeyTransport.cs` — обе операции, валидация и очистка.
3. `BelTCrypto.Core/Factories/BignKeyTransportFactory.cs` — фабрика.
4. `BelTCrypto.Tests/BignKeyTransportTests.cs` — Г.4/Г.5, Bee2 16 байт, round-trip 3 кривых, размеры и повреждения.

Существующие файлы меняются только при фактически найденном дефекте зависимости, с отдельным регрессионным тестом.

## 6. Верификация и откат

```bash
dotnet build BelTCrypto.Net.sln --nologo
dotnet test BelTCrypto.Net.sln --no-build --nologo
git diff --check
```

Требуется PASS всех AC-1…AC-14 и полного набора тестов. Откат — удаление четырёх новых файлов; миграций нет.

Источники: `docs/bign-2.96/spec/072Transport.tex`; `94Test.tex`, Г.4/Г.5; `docs/bee2/src/crypto/bign/bign_keyt.c`.
