# Использование BelTCrypto.Net

Библиотека реализует криптографические алгоритмы **belt** (СТБ 34.101.31-2020) и **bign** (СТБ 34.101.45-2013). Объекты создаются через статические фабрики из `BelTCrypto.Core.Factories`; данные передаются через `Span<byte>` и `ReadOnlySpan<byte>`.

## Подключение

Добавьте ссылку на проекты `BelTCrypto.Core` и, если нужны защищённые ключи, `BelTCrypto.Net`. Требуется .NET 10.

```csharp
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;
```

Ключ belt — 32 байта, синхропосылка (IV) — 16 байт. Выходной буфер должен иметь требуемый размер. Для новых сообщений используйте новые случайные синхропосылки; их повторное использование с тем же ключом недопустимо там, где этого требует режим.

## Назначение функций belt

| Фабрика | Алгоритм | Для чего использовать |
|---|---|---|
| `BelTBlockFactory` | `belt-block` | Низкоуровневое шифрование одного блока; обычно нужен режим ниже. |
| `BelTEcbFactory` | `belt-ecb` | Шифрование независимых блоков; для общих сообщений предпочтителен защищённый режим с IV. |
| `BelTCbcFactory` | `belt-cbc` | Шифрование данных с цепочкой блоков и IV. |
| `BelTCfbFactory` | `belt-cfb` | Поточное шифрование блоками с IV. |
| `BelTCtrFactory` | `belt-ctr` | Шифрование в режиме счётчика. |
| `BelTHashFactory` | `belt-hash` | Получение 32-байтового хэша данных. |
| `BelTMacFactory` | `belt-mac` | Проверка целостности и подлинности сообщения по секретному ключу. |
| `BelTAuthenticatedFactory` | `belt-dwp`, `belt-che` | Одновременное шифрование и проверка целостности сообщения и открытых связанных данных. |
| `BelTCompressorFactory` | `belt-compress` | Внутреннее сжатие блоков для построения других механизмов. |
| `BelTKeyServiceFactory` | `belt-keyexpand`, `belt-keyrep` | Развёртывание и преобразование ключей. |
| `BelTKwpFactory` | `belt-kwp` | Защита и восстановление ключевых данных. |
| `BelTDiskEncryptionFactory` | `belt-bde`, `belt-sde` | Шифрование секторов диска с учётом их номеров. |
| `BeltFmtFactory` | `belt-fmt` | Форматное шифрование данных ограниченной длины. |

## Примеры belt

### Хэширование

```csharp
byte[] data = "Сообщение"u8.ToArray();
byte[] hash = new byte[32];
BelTHashFactory.Create().ComputeHash(data, hash);
```

Хэш не заменяет подпись или имитовставку: он не использует секретный ключ.

### Шифрование CBC

```csharp
byte[] key = new byte[32];       // Заполните секретным ключом.
byte[] iv = new byte[16];        // Заполните новой синхропосылкой.
byte[] plaintext = "Секретное сообщение"u8.ToArray();
byte[] encrypted = new byte[plaintext.Length];

var cbc = BelTCbcFactory.Create();
cbc.Encrypt(plaintext, key, iv, encrypted);

byte[] decrypted = new byte[encrypted.Length];
cbc.Decrypt(encrypted, key, iv, decrypted);
```

CBC не подтверждает целостность. Если нужно обнаруживать изменение данных, используйте `belt-dwp`/`belt-che` или отдельный MAC.

### Имитовставка MAC

```csharp
byte[] mac = new byte[8];
var beltMac = BelTMacFactory.Create();
beltMac.Compute(data, key, mac);
bool valid = beltMac.Verify(data, key, mac);
```

### Аутентифицированное шифрование DWP

```csharp
byte[] associatedData = "Заголовок"u8.ToArray();
byte[] tag = new byte[8];
byte[] protectedText = new byte[plaintext.Length];
byte[] restoredText = new byte[plaintext.Length];

var dwp = BelTAuthenticatedFactory.Create();
dwp.Protect(plaintext, associatedData, key, iv, protectedText, tag);
bool authentic = dwp.Unprotect(protectedText, associatedData, tag, key, iv, restoredText);
```

Используйте `restoredText` только при `authentic == true`.

## Назначение функций bign

| Фабрика | Для чего использовать |
|---|---|
| `BignCurveParametersFactory` | Получение стандартных параметров curve256v1/curve384v1/curve512v1. |
| `BignEcParametersServiceFactory` | Генерация и проверка параметров эллиптической кривой. |
| `BignKeyServiceFactory` | Генерация пары ключей, вычисление и проверка открытого ключа. |
| `BignSignatureServiceFactory` | Выработка и проверка обычной электронной подписи. |
| `BignIdentitySignatureServiceFactory` | Извлечение ключей идентификатора, выработка и проверка IBS. |
| `BignKeyTransportFactory` | Передача ключа получателю в защищённом токене. |
| `BignNonceGeneratorFactory` | Детерминированная генерация одноразового ключа `bign-genk`. |
| `BignOidCodecFactory` | DER-кодирование и декодирование OID. |
| `BignAsn1CodecFactory` | DER для параметров, алгоритмов, открытых ключей, подписей и токенов. |

### Подпись и проверка

```csharp
var parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
using var pair = BignKeyServiceFactory.Create().GenerateKeyPair(parameters);
var signer = BignSignatureServiceFactory.Create();
byte[] signature = new byte[48];

signer.SignDeterministic(parameters, data, pair.PrivateKey, default, signature);
bool signatureValid = signer.Verify(parameters, data, signature, pair.PublicKey);
```

`Sign` использует случайный одноразовый ключ, `SignDeterministic` — `bign-genk` и дополнительные данные. Для `hspec` применяйте `SignHash`/`VerifyHash`, передавая готовый хэш нужной длины и DER OID алгоритма хэширования.

### ASN.1 DER открытого ключа

```csharp
var domain = BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1");
var info = new BignSubjectPublicKeyInfo(domain, pair.PublicKey);
var codec = BignAsn1CodecFactory.CreateSubjectPublicKeyInfo();

byte[] der = codec.Encode(info);
BignSubjectPublicKeyInfo decoded = codec.Decode(der);
```

## Защищённое хранение закрытого ключа

`SecureBignPrivateKeyFactory` создаёт ключ, который хранится XOR-замаскированным в pinned-массивах. Managed-провайдеры временно размаскируют его на стеке и очищают память после операции.

```csharp
using BelTCrypto.Net.Factories;

using var privateKey = SecureBignPrivateKeyFactory.Create(parameters, pair.PrivateKey);
var managedSigner = ManagedBignProviderFactory.CreateSignature();
managedSigner.SignDeterministic(privateKey, data, default, signature);
```

Освобождайте такие ключи через `using`/`Dispose`. `ManagedBignProviderFactory` также создаёт провайдеры IBS и разбора токена транспорта ключа.

## Дополнительные примеры

Полные вызовы с официальными проверочными значениями находятся в `BelTCrypto.Tests/`: отдельные файлы соответствуют алгоритмам belt, bign, ASN.1 и защищённым ключам. Общее описание проекта — в `README.md`.
