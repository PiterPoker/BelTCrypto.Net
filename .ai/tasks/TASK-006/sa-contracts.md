# TASK-006 — Системные контракты bign-keytransport

## 1. Системный контекст

Новый публичный сервис Core использует `BignCurveParameters`, `IBignCurve`, `IBignField`, `IBignKeyService`, `IBelTKwp` и `BignRandomFillHandler`. Создание через статическую фабрику; конкретная реализация внутренняя, состояния между вызовами нет. Сеть, ASN.1 и хранение отсутствуют.

## 2. Синхронные API

Обозначение `n = parameters.OperandBytes` (32/48/64). Все числа и координаты — little-endian.

`Wrap(parameters, key, header, publicKey, token)`:
- key: обязательный ReadOnlySpan, длина >=16;
- header: ровно 16 байт;
- publicKey: ровно 2n байт, валидный Q;
- token: ровно `key.Length+n+16` байт;
- результат: `x_R || belt-kwp(key, header, theta)`;
- k получается отбраковкой случайных кандидатов `1..q-1`, максимум 1024 попытки.

`TryUnwrap(parameters, token, header, d, key) -> bool`:
- token: не короче `n+32` байт;
- header: ровно 16 байт;
- d: ровно n байт и `1<=d<q`;
- key: ровно `token.Length-n-16` байт;
- true: X восстановлен и key полностью записан;
- false: токен, d, точка или целостность недействительны, key очищен.

Детерминированные контрольные примеры используют фабрику с заданным `BignRandomFillHandler`, отдельный метод передачи k не добавляется.

## 3. Асинхронные контракты

Не используются. TryUnwrap идемпотентен и не изменяет token/header/d. Wrap использует новый k при каждом вызове.

## 4. Криптографические и security-контракты

- `R=kG`, `theta=<kQ>_256`: младшие 32 байта LE x-координаты kQ.
- Токен содержит x_R длины n, затем belt-keywrap(X,I,theta) длины |X|+16.
- Разбор: отклонить `x_R>=p`; `rhs=x_R^3+a*x_R+b mod p`; `y_R=rhs^((p+1)/4) mod p`; требуется `y_R^2=rhs`.
- `theta=<dR>_256`; `belt-keyunwrap` должен подтвердить и целостность, и I.
- k, theta, d и частичный X затираются на всех путях; секреты не попадают в сообщения ошибок и логи.
- Внешние кодировки и KeyTransRecipientInfo не входят в задачу.

## 5. Логическая модель

Сохраняемых сущностей нет. Параметры кривой неизменяемы. При исключении Wrap token очищается; при false/исключении TryUnwrap key очищается.

## 6. Ошибки и граничные случаи

| Код | Условие | Результат |
|---|---|---|
| ARG-001 | Неверные размеры key/header/publicKey/token/d | ArgumentException |
| TRANS-001 | key короче 16 байт | ArgumentException |
| TRANS-002 | Q не прошёл bign-valpubkey | ArgumentException |
| TRANS-003 | Источник k недоступен/1024 недопустимых кандидата | CryptographicException |
| TRANS-004 | Токен короче n+32 | false, key очищен |
| TRANS-005 | d вне 1..q-1 | false, key очищен |
| TRANS-006 | x_R>=p или R не существует | false, key очищен |
| TRANS-007 | Нарушена целостность или I | false, key очищен |

Входной Span имеет целую байтовую длину. Пересечение входа и выхода не поддерживается; при обнаружении пересечения — ARG-001.

## 7. Матрица трассируемости

| AC | Контракт |
|---|---|
| AC-1/AC-2 | Wrap/TryUnwrap, эталоны Г.4/Г.5 |
| AC-3/AC-4 | Wrap/TryUnwrap, 16+ байт и все кривые |
| AC-5 | ARG-001/TRANS-001 |
| AC-6 | TRANS-002 |
| AC-7 | TRANS-005 |
| AC-8 | TRANS-004 |
| AC-9/AC-10 | TRANS-006 |
| AC-11 | TRANS-005/006/007 |
| AC-12 | §2 и §5 |
| AC-13 | §4 |
| AC-14 | §3 |

## 8. Блокеры

Блокеров нет. Источники: `docs/bign-2.96/spec/072Transport.tex`, п. 7.2; `docs/bee2/src/crypto/bign/bign_keyt.c`, bignKeyWrapEc/bignKeyUnwrapEc; `BelTCrypto.Core/Interfaces/IBelTKwp.cs`.
