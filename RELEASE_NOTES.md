xmldsig 1.0.0 signs Brazilian fiscal XML documents and verifies the integrity of the referenced element.
It requires Java 25 or later.

## Use the library

Add `io.github.robsonkades:xmldsig:1.0.0` to your Maven project. Create one `XmlSigner` per certificate
and reuse it across requests. Signing accepts bytes, strings or streams and supports DOM customization
before the signature is computed.

- The default input limit is 8 MiB per document. Share an `XmlLimits` instance to bound concurrent work.
- Signing uses RSA-SHA1 with SHA-1 digests. Verification also accepts RSA-SHA256 and SHA-256.
- Verification uses the embedded certificate. Applications remain responsible for certificate trust
  and for consuming the element covered by the signature.

See the [integration guide](https://github.com/robsonkades/xmldsig/blob/v1.0.0/docs/USAGE.md)
for the NF-e example, module path dependencies and signature profile.

## Verify the downloads

The binary, sources and Javadoc JARs each have a detached OpenPGP signature. Download the three
JARs and `SHA256SUMS` into the same directory and run `sha256sum -c SHA256SUMS` to check the files.
