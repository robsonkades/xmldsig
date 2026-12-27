<div align="center">

# xmldsig

**Sign Brazilian fiscal XML in Java and verify the integrity of the signed element.**

[![Java 25+](https://img.shields.io/badge/Java-25%2B-1f5e86?style=flat-square)](pom.xml)
[![Maven](https://img.shields.io/badge/Maven-3.9%2B-9b3154?style=flat-square)](CONTRIBUTING.md)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-28785c?style=flat-square)](LICENSE)

[Português do Brasil](README.pt-BR.md) · [Quick start](#quick-start) · [Integration guide](docs/USAGE.md) · [Benchmarks](benchmarks/README.md) · [Contributing](CONTRIBUTING.md)

</div>

Load a certificate once and share a thread-safe `XmlSigner` across requests. Sign bytes, text
or streams, optionally changing the parsed DOM before signing. Verification works independently
of the signer and reads the certificate embedded in the XML.

```java
XmlSigner signer = XmlSigner.of(credential);
byte[] signed = signer.sign(xmlBytes);
VerificationResult result = XmlSigner.verifyIntegrity(signed);
```

## Quick start

With JDK 25 and Maven 3.9+, run the [fiscal document tests](src/test/java/io/github/robsonkades/xmldsig/FiscalDocumentSigningTest.java)
from the repository root. They use a disposable PKCS#12 file and six small XML samples.

```sh
mvn -Dtest=FiscalDocumentSigningTest test
```

To use this checkout in another application, install the snapshot in your local Maven repository.
You can also [consume a published snapshot](RELEASING.md#development-snapshots) from Central Portal.

```sh
mvn install
```

Add the matching dependency to the application's `pom.xml`.

```xml
<dependency>
  <groupId>io.github.robsonkades</groupId>
  <artifactId>xmldsig</artifactId>
  <version>1.0.0-SNAPSHOT</version>
</dependency>
```

## Sign and verify

The example uses `java.security.KeyStore` and types from `io.github.robsonkades.xmldsig`.
Supply a `Path` to your PKCS#12 file, the store and key passwords as `char[]`, and the XML as
a `byte[]`. See the [runnable example](docs/USAGE.md#run-the-nf-e-example) to try it with the test certificate.

```java
// At startup, once per certificate
KeyStore store = KeyStore.getInstance(pfxPath.toFile(), storePassword);
SigningCredential credential = SigningCredential.fromKeyStore(store, keyPassword);
XmlSigner signer = XmlSigner.of(credential);

// For each document
byte[] signed = signer.sign(xmlBytes);
VerificationResult result = XmlSigner.verifyIntegrity(signed);
if (!result.valid()) {
    throw new IllegalStateException(result.detail());
}
```

> [!IMPORTANT]
> A valid result checks the signature with the embedded key. Your application must establish
> certificate trust separately and use the data covered by the reference. Other fields can
> sit outside the signed element.

## What gets signed?

The signer selects the **first element with an `Id` attribute** after customization. It appends
`Signature` to the root. For a round trip, place the target directly under the root and give
it a unique, nonblank `Id`. This simplified NF-e shows where the reference points.

```xml
<NFe xmlns="http://www.portalfiscal.inf.br/nfe">
  <infNFe Id="NFe123">…</infNFe>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>…<Reference URI="#NFe123">…</Reference></SignedInfo>
    …
  </Signature>
</NFe>
```

| Tested layout | Signed element | Sample XML |
| --- | --- | --- |
| NF-e and NFC-e | `infNFe` | [Model 55](src/test/resources/fiscal/nfe.xml) · [Model 65](src/test/resources/fiscal/nfce.xml) |
| CT-e | `infCte` | [CT-e](src/test/resources/fiscal/cte.xml) |
| MDF-e | `infMDFe` | [MDF-e](src/test/resources/fiscal/mdfe.xml) |
| National NFS-e | `infNFSe` | [NFS-e](src/test/resources/fiscal/nfse.xml) |
| NF-e event | `infEvento` | [Event](src/test/resources/fiscal/evento-nfe.xml) |

The samples exercise XML structure and signature round trips. Check schema compliance and
acceptance with the intended fiscal authority separately.

## Integration choices

| If you need to… | Start here |
| --- | --- |
| Select a certificate from several entries | [Choose a keystore alias](docs/USAGE.md#choose-a-credential) |
| Write directly to a response stream | [Compare input and output forms](docs/USAGE.md#choose-an-input-form) |
| Change the XML before computing the digest | [Compose DOM customizers](docs/USAGE.md#customize-before-signing) |
| Change the default **8 MiB** input limit or cap concurrent work | [Share limits](docs/USAGE.md#bound-input-and-concurrency) |
| Check compatibility with the fixed **RSA-SHA1** signing profile | [Review the signature profile](docs/USAGE.md#signature-profile) |
| Diagnose an invalid result or an exception | [Troubleshoot a call](docs/USAGE.md#troubleshooting) |
| Use the library on the Java module path | [Configure JPMS](docs/USAGE.md#use-the-module-path) |

[Generate the API reference](CONTRIBUTING.md#generate-javadoc) · [Read the technical analysis in Portuguese](docs/ANALISE_CODEBASE.md)
