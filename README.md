# BelTCrypto.Net

<<<<<<< HEAD
**BelTCrypto.Net** — реализация национальных криптографических стандартов Республики Беларусь **СТБ 34.101.31-2020 (belt)** и **СТБ 34.101.45-2013 (bign)** на платформе .NET.

Проект включает алгоритмы шифрования, хэширования, управления ключами, электронной цифровой подписи и транспорта ключей, определённые в стандартах.

## Стек технологий
* **Платформа:** .NET 10
* **Язык:** C#
* **Оптимизация:** `Span<T>`, `ReadOnlySpan<T>`, `stackalloc` (Memory-safe, Low-allocation).
* **Тестирование:** NUnit 4 (эталоны СТБ 34.101.31, Приложение А; СТБ 34.101.45, Приложения А/Г/Д).

## Реализованные алгоритмы
Библиотека реализует **все** компоненты стандарта belt:
=======
**BelTCrypto.Net** — это высокопроизводительная реализация национального стандарта Республики Беларусь **СТБ 34.101.31-2020 (belt)** на платформе .NET. 

Проект включает в себя полную реализацию всех алгоритмов шифрования, хеширования и управления ключами, определенных в стандарте.

## Стек технологий
* **Платформа:** .NET 8.0+ / .NET 9.0
* **Язык:** C# 12/13
* **Оптимизация:** `Span<T>`, `ReadOnlySpan<T>`, `stackalloc` (Memory-safe, Low-allocation).
* **Тестирование:** NUnit 4 (верификация по эталонным векторам Приложения А).

## Реализованные алгоритмы
Библиотека реализует **все** компоненты стандарта:
>>>>>>> ca91c375c3804ee12e62fc31b357c117b9e59034
* **Базовые:** `belt-block` (128/192/256 бит), `belt-hash`, `belt-compress`.
* **Режимы:** `ECB`, `CBC`, `CFB`, `CTR`, `MAC`.
* **Комбинированные (AEAD):** `belt-dwp`, `belt-che`.
* **Управление ключами:** `belt-keyexpand`, `belt-keyrep`, `belt-kwp`.
* **Специальные:** `belt-bde`, `belt-sde` (дисковое шифрование), `belt-fmt` (форматное).

<<<<<<< HEAD
### Алгоритмы bign

* **Параметры и ключи:** стандартные кривые `bign-curve256v1`, `bign-curve384v1`, `bign-curve512v1`, генерация и проверка параметров и ключевых пар.
* **Электронная цифровая подпись:** `bign-with-hbelt`, `bign-with-hspec`, детерминированный одноразовый ключ `bign-genk`.
* **Транспорт ключа:** `bign-keytransport`.
* **Идентификационная подпись:** `bign-ibs-with-hbelt`, `bign-ibs-with-hspec`.
* **Кодирование:** DER OID и ASN.1-объекты Приложения Д СТБ 34.101.45-2013.
* **Защита ключей:** XOR-маскирование закрытых ключей в pinned-массивах, временное размаскирование на стеке и обязательная очистка после операции.

### Пример подписи bign

```csharp
using BelTCrypto.Core;
using BelTCrypto.Core.Factories;

var parameters = BignCurveParametersFactory.Get(BignNamedCurve.Curve256V1);
var keys = BignKeyServiceFactory.Create().GenerateKeyPair(parameters);
using (keys)
{
    byte[] message = System.Text.Encoding.UTF8.GetBytes("Сообщение");
    byte[] signature = new byte[48];
    var signer = BignSignatureServiceFactory.Create();

    signer.SignDeterministic(parameters, message, keys.PrivateKey,
        additionalData: default, signature);

    bool valid = signer.Verify(parameters, message, signature, keys.PublicKey);
}
```

### Пример защищённого закрытого ключа

```csharp
using BelTCrypto.Net.Factories;

using var privateKey = SecureBignPrivateKeyFactory.Create(parameters, keys.PrivateKey);
var managedSigner = ManagedBignProviderFactory.CreateSignature();
byte[] managedSignature = new byte[48];

managedSigner.SignDeterministic(privateKey, message,
    additionalData: default, managedSignature);
```

### Пример ASN.1 DER

```csharp
var domain = BignDomainParameters.Named("1.2.112.0.2.0.34.101.45.3.1");
var publicKeyInfo = new BignSubjectPublicKeyInfo(domain, keys.PublicKey);
var codec = BignAsn1CodecFactory.CreateSubjectPublicKeyInfo();

byte[] der = codec.Encode(publicKeyInfo);
BignSubjectPublicKeyInfo decoded = codec.Decode(der);
byte[] publicKey = decoded.PublicKey;
```

Для `bign-with-hspec` и `bign-ibs-with-hspec` вызывающая сторона предоставляет готовое хэш-значение требуемой длины и DER OID алгоритма хэширования. Встроенные операции `with-hbelt` используют `belt-hash` и предназначены для уровня стойкости 128 бит. Арифметика `BigInteger` не обеспечивает постоянное время секретных вычислений.

## Как запустить

### 1. Требования
Убедитесь, что у вас установлен [.NET SDK 10.0](https://dotnet.microsoft.com/download).
=======
## Как запустить

### 1. Требования
Убедитесь, что у вас установлен [.NET SDK 8.0](https://dotnet.microsoft.com/download) или выше.
>>>>>>> ca91c375c3804ee12e62fc31b357c117b9e59034

### 2. Клонирование и сборка
```bash
git clone https://github.com/PiterPoker/BelTCrypto.Net.git
cd BelTCrypto.Net
dotnet build
```

### 3. Запуск тестов
Верификация алгоритмов по официальным таблицам СТБ:
```bash
dotnet test
```

## Лицензия
Проект распространяется под лицензией MIT.
