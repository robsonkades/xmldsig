# Integrating xmldsig

[Overview](../README.md) · [Example](#run-the-nf-e-example) · [Credentials](#choose-a-credential) · [Limits](#bound-input-and-concurrency) · [Verification](#signature-profile) · [Troubleshooting](#troubleshooting)

## Run the NF-e example

From the repository root, build the library and copy its runtime dependencies with JDK 25 and Maven 3.9+.

```sh
mvn package dependency:copy-dependencies "-DincludeScope=runtime"
```

Save this example as `target/SignNFe.java`. It uses the [sample NF-e](../src/test/resources/fiscal/nfe.xml)
and the disposable test keystore. The password is public and belongs only to that fixture.

```java
import io.github.robsonkades.xmldsig.SigningCredential;
import io.github.robsonkades.xmldsig.VerificationResult;
import io.github.robsonkades.xmldsig.XmlSigner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;

class SignNFe {
    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of("src/test/resources");
        char[] password = "changeit".toCharArray();
        KeyStore store = KeyStore.getInstance(fixtures.resolve("test-keystore.p12").toFile(), password);
        SigningCredential credential = SigningCredential.fromKeyStore(store, password, "test");
        XmlSigner signer = XmlSigner.of(credential);

        byte[] xml = Files.readAllBytes(fixtures.resolve("fiscal/nfe.xml"));
        byte[] signed = signer.sign(xml);
        VerificationResult result = XmlSigner.verifyIntegrity(signed);
        if (!result.valid()) {
            throw new IllegalStateException(result.detail());
        }
        Files.write(Path.of("target/nfe-signed.xml"), signed);
        System.out.println(result.detail());
    }
}
```

On Windows, run the source file with a semicolon between classpath entries.

```powershell
java -cp "target/classes;target/dependency/*" target/SignNFe.java
```

On Linux or macOS, use a colon.

```sh
java -cp "target/classes:target/dependency/*" target/SignNFe.java
```

The program prints `OK` and writes `target/nfe-signed.xml`. Inspect `Reference/@URI` in that
file. The fragment after `#` should match `infNFe/@Id`. The `Signature` is a child of `NFe`
alongside `infNFe`.

## Choose a credential

[SigningCredential](../src/main/java/io/github/robsonkades/xmldsig/SigningCredential.java) accepts
a private key and a nonempty, leaf-first X.509 certificate chain. It takes an immutable copy
of the list. The caller is responsible for matching the private key to the signing certificate.
Only the leaf certificate goes into the signature.

When the keystore contains multiple entries, select the alias explicitly.

```java
SigningCredential credential = SigningCredential.fromKeyStore(store, keyPassword, alias);
XmlSigner signer = XmlSigner.of(credential);
```

An omitted, null or blank alias selects the first key entry returned by the store. A secret
key or an entry without an X.509 certificate can cause this call to fail even if another entry
would work. Keep the store password and key password separate when they differ. The caller
owns the password arrays and can clear them after loading.

Reuse the signer for the lifetime of that credential and replace it when rotating certificates.
For A3 devices, `isLikelyHardwareKey()` checks whether the key exposes RSA CRT parameters.
Software providers can also hide these parameters. Determine the concurrency supported by the
actual PKCS#11 provider and token before sharing the signer under load.

## Choose an input form

| Input | Signing | Verification | Important behavior |
| --- | --- | --- | --- |
| `byte[]` | `signer.sign(bytes)` | `XmlSigner.verifyIntegrity(bytes)` | Preserves the original input bytes for parsing. Signing returns new UTF-8 bytes. |
| `String` | `signer.sign(text)` | `XmlSigner.verifyIntegrity(text)` | Encodes the string as UTF-8 before parsing. Omit the encoding declaration or declare UTF-8. |
| Streams | `signer.sign(input, output)` | Supply bytes or text to verify | Builds a DOM, then writes UTF-8 in 8 KiB chunks without collecting the entire output in an array. |

For a document declared in another encoding, pass the original bytes or a stream to signing.
The parser rejects DTDs and skips comments. The output has no XML declaration or added
indentation. CDATA sections and processing instructions inside the root are preserved.

The stream overload leaves both streams open and flushes the output on success. A failed write
can leave partial data in the destination. If a response must be all-or-nothing, sign to a
byte array before sending it.

## Customize before signing

Each signing overload accepts a [DocumentCustomizer](../src/main/java/io/github/robsonkades/xmldsig/DocumentCustomizer.java)
as its last argument. Compose changes with `andThen` to share a single parse. This example
assumes the NF-e structure shown above.

```java
DocumentCustomizer setVersion = document -> {
    var nodes = document.getElementsByTagNameNS("http://www.portalfiscal.inf.br/nfe", "infNFe");
    var info = (org.w3c.dom.Element) nodes.item(0);
    info.setAttribute("versao", "4.00");
};
DocumentCustomizer prepare = XmlMinify.minify().andThen(setVersion);
byte[] signed = signer.sign(xmlBytes, prepare);
```

Complete mutations during the callback and leave a well-formed DOM with valid namespace
declarations. The signer selects the target **after** the last callback. An unchecked exception
stops the chain and propagates to the caller. A shared callback can run concurrently on
different documents.

> [!CAUTION]
> `XmlMinify` removes whitespace-only text nodes when their parent has an element child.
> This can change mixed content, including text marked with `xml:space="preserve"`. Use it only
> when that whitespace is insignificant. `minify(false)` keeps comments already present in
> the DOM for subsequent callbacks. The signing parser and serializer still omit comments.

## Bound input and concurrency

[XmlLimits.DEFAULT](../src/main/java/io/github/robsonkades/xmldsig/XmlLimits.java) accepts up to
**8 MiB per input** and leaves concurrency to the application. For a size limit alone, use
`new XmlLimits(maxInputBytes)`. To share four slots across signing and verification, pass the
same instance to both paths.

```java
XmlLimits limits = new XmlLimits(16L * 1024 * 1024, 4);
XmlSigner signer = XmlSigner.of(credential, limits);
byte[] signed = signer.sign(xmlBytes);
VerificationResult result = XmlSigner.verifyIntegrity(signed, limits);
```

- Signing counts the original input. Verification counts the entire signed document. A document
  near the ceiling can pass signing and exceed the limit during verification.
- A string counts by its UTF-8 size. At the limit, a stream may consume one extra byte to detect overflow.
- The ceiling applies to input bytes. The DOM, callback allocations and output can grow larger.
- A busy instance rejects a call immediately with `RejectedExecutionException` before reading input.
  It holds each slot through completion, including a stream's final flush. There is no internal queue.
- Static verification without a `limits` argument always uses the default, even if the signer used custom limits.

## Signature profile

| Property | Signing | Verification |
| --- | --- | --- |
| Target | First element bearing `Id` in document order, including the root | One local `#Id` reference matching a unique element with the same parent as `Signature` |
| Placement | Appends `Signature` to the root | Exactly one XMLDSig `Signature` in the document |
| Signature method | RSA-SHA1 | RSA-SHA1 or RSA-SHA256 |
| Digest | SHA-1 | SHA-1 or SHA-256 |
| Signed information | Inclusive canonicalization without comments | Inclusive canonicalization with or without comments |
| Reference transforms | Enveloped signature, then inclusive canonicalization without comments | Either step may be omitted. When both occur, the enveloped transform comes first. |
| Certificate | Embeds the leaf in `KeyInfo` | Selects the first X.509 certificate in `X509Data`. The key selector rejects RSA moduli below 1,024 bits. |

The signing algorithms are fixed. Confirm that the receiving system accepts this profile.
A blank first `Id` stops signing. A deeply nested target can be signed, then fail verification
because the signature was appended to the root. Use one direct child with a unique identifier
and avoid adding a second signature to an already signed document.

Before the provider decodes certificates, [SignaturePolicy](../src/main/java/io/github/robsonkades/xmldsig/SignaturePolicy.java)
checks the signature subtree. It permits up to 256 nodes including whitespace text, 131,072
UTF-16 code units across node and attribute values, and eight XMLDSig certificate elements.
These limits are independent of `XmlLimits`.

> [!IMPORTANT]
> `VerificationResult.valid()` reports structural and cryptographic integrity with the embedded
> key. The caller must establish trust in the signer and check that the referenced element is the
> one the application consumes. The verifier compares parents and does not enforce a fiscal
> element name, a specific root or an XSD. The result contains a boolean and a diagnostic only.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `CredentialException` | Check the store, key password, alias, private key and leaf certificate encoding. |
| `XmlSignatureException` | Check XML syntax, byte limits, first `Id` and the underlying I/O or provider cause. |
| `result.valid() == false` | Read `result.detail()` for a missing signature, profile rejection or mismatch. Treat the message as a diagnostic and branch on `valid()`. |
| `RejectedExecutionException` | Check shared concurrency and slow output flushes. Apply backpressure in the caller. |
| Exception from a customizer | Check the callback and its DOM assumptions. Its exceptions propagate unchanged. |
| Santuario initialization fails with `ignoreLineBreaks` | Set `-Dorg.apache.xml.security.ignoreLineBreaks=true` when starting the JVM, before any library initializes Santuario. |

## Use the module path

The packaged JAR exports `io.github.robsonkades.xmldsig`. The classpath example above works
with the runtime dependencies from the library POM. For a named module, use the packaged JAR
and add the Jakarta APIs below to the consuming project's dependencies. Santuario 4.0.4
requires their modules and declares the artifacts with `provided` scope.

```xml
<dependency>
  <groupId>jakarta.activation</groupId>
  <artifactId>jakarta.activation-api</artifactId>
  <version>2.1.3</version>
</dependency>
<dependency>
  <groupId>jakarta.xml.bind</groupId>
  <artifactId>jakarta.xml.bind-api</artifactId>
  <version>4.0.2</version>
</dependency>
```

If the application works with DOM types, include `java.xml` explicitly in its descriptor.
The [library descriptor](../src/main/moditect/module-info.java) reads that module without
re-exporting it.

```java
module example.fiscal {
    requires io.github.robsonkades.xmldsig;
    requires java.xml;
}
```

[Back to the README](../README.md) · [Build and Javadoc](../CONTRIBUTING.md) · [Benchmark guide](../benchmarks/README.md)
