using System.Reflection;

namespace BelTCrypto.Tests;

[TestFixture]
[Description("Карта обязательных эталонов Приложения Г на публичные API bign")]
public class BignStandardExamplesIntegrationTests
{
    [TestCase(typeof(BignKeyServiceTests), "ComputePublicKey_AppendixG1AndG2Vectors_MatchStandard", "Г.1")]
    [TestCase(typeof(BignSignatureServiceTests), "Sign_G2_MatchesStandard", "Г.2")]
    [TestCase(typeof(BignSignatureServiceTests), "Verify_G3_MatchesStandard", "Г.3")]
    [TestCase(typeof(BignKeyTransportTests), "Wrap_G4_MatchesStandardAndUnwraps", "Г.4")]
    [TestCase(typeof(BignKeyTransportTests), "Unwrap_G5_MatchesStandardAndIsRepeatable", "Г.5")]
    [TestCase(typeof(BignSignatureServiceTests), "SignDeterministic_G6_UsesExpectedNonce", "Г.6")]
    [TestCase(typeof(BignSignatureServiceTests), "SignDeterministic_G7_UsesExpectedNonce", "Г.7")]
    [TestCase(typeof(BignIdentitySignatureTests), "TryExtract_G8_MatchesStandard", "Г.8")]
    [TestCase(typeof(BignIdentitySignatureTests), "Sign_G9_MatchesStandard", "Г.9")]
    [TestCase(typeof(BignIdentitySignatureTests), "Verify_G10_MatchesStandard", "Г.10")]
    public void StandardExample_HasPublicApiRegressionTest(Type fixture, string methodName, string example)
    {
        MethodInfo? method = fixture.GetMethod(methodName, BindingFlags.Instance | BindingFlags.Public);

        Assert.Multiple(() =>
        {
            Assert.That(method, Is.Not.Null, example);
            Assert.That(method!.GetCustomAttributes<TestAttribute>(), Is.Not.Empty, example);
        });
    }
}
