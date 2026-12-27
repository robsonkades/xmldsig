# xmldsig security

## Report a vulnerability

Send a private email to the address on [the maintainer's GitHub profile](https://github.com/robsonkades)
with the subject **xmldsig security report**. The [project POM](pom.xml) also lists the address under
`developers`. Keep vulnerability details out of public issues and pull requests.

Include the affected version or commit, JDK, operation and input format. Describe the expected behavior,
what you observed and the impact on your application. If possible, provide a minimal reproduction with
synthetic XML and a disposable test certificate.

Never send private keys, passwords, production keystores, token PINs or customer documents. Remove identifying
data from logs and exception messages before sharing them.

## Before deployment

- Authorize each signing operation and select the credential for the correct issuer. Protect the private key
  and [check how the keystore alias is selected](docs/USAGE.md#choose-a-credential).
- Treat `XmlSigner.verifyIntegrity` as an integrity check using the embedded certificate. Validate certificate
  trust and signer identity separately. Check that your application uses the element covered by the reference.
- Review the [signature profile](docs/USAGE.md#signature-profile) with the receiving system. Signing uses
  RSA-SHA1 and SHA-1. Verification also accepts RSA-SHA256 and SHA-256.
- Set [input and concurrency limits](docs/USAGE.md#bound-input-and-concurrency) for your workload. Allow space
  for the signature when verifying. The input byte limit does not cap memory used by the DOM or customizers.
- Test representative documents against the applicable schema and fiscal authority. The repository's
  [sample documents](src/test/resources/fiscal) exercise local signing and verification.
