# Contributing to xmldsig

[Project overview](README.md) · [Integration guide](docs/USAGE.md) · [Benchmarks](benchmarks/README.md) · [Technical review in Portuguese](docs/ANALISE_CODEBASE.md)

Bug reports, documentation fixes, reproducible examples and code changes are welcome. Please read
the [code of conduct](CODE_OF_CONDUCT.md) before participating.

## Choose a starting point

Search [existing issues](https://github.com/robsonkades/xmldsig/issues) for related work. If you find a match,
add a reproduction or a test case. Otherwise, [open an issue](https://github.com/robsonkades/xmldsig/issues/new)
for a bug, feature request or documentation problem. For a bug, include the version, JDK, input format and
expected result. Use synthetic data in public examples.

Small fixes can go straight to a pull request. If you plan to change the public API, signing profile,
verification rules or default limits, discussing the change in an issue first helps identify compatibility risks.

### Private reports

For a suspected vulnerability, follow the [security reporting instructions](SECURITY.md#report-a-vulnerability).
Use **xmldsig security report** as the email subject. Keep details out of public issues and pull requests.

For a conduct concern, follow the [private reporting instructions](CODE_OF_CONDUCT.md#reporting-a-concern).

## Build and test

Fork the repository, clone your fork and create a branch from the latest `master`. Use **JDK 25** and
**Maven 3.9+**. Run `mvn -version` to check the JDK Maven actually uses. To use the same Maven version
as CI, replace `mvn` with `bash ./mvnw` on Linux or macOS, or `.\mvnw.cmd` on Windows. Run all commands
below from the repository root.

| Goal | Command |
| --- | --- |
| Run the library tests | `mvn test` |
| Run one suite | `mvn -Dtest=XmlSignerTest test` |
| Build the library, sources and API reference | `mvn verify` |
| Install this version for a local consumer | `mvn install` |
| Build both the library and benchmarks as in CI | `mvn -B -ntp -f benchmarks/reactor.xml clean verify` |

The [root POM](pom.xml) enables artifact signing only in the `release` profile. Development builds
run the XML signature tests without publishing credentials. The `clean` phase removes previous build outputs,
including any local benchmark results under `target`.

## Find the relevant code

| Change | Start with | Check with |
| --- | --- | --- |
| Key selection and certificates | [SigningCredential](src/main/java/io/github/robsonkades/xmldsig/SigningCredential.java) | [SigningCredentialTest](src/test/java/io/github/robsonkades/xmldsig/SigningCredentialTest.java) |
| Target selection, policy and verification | [XmlSigner](src/main/java/io/github/robsonkades/xmldsig/XmlSigner.java), [SignaturePolicy](src/main/java/io/github/robsonkades/xmldsig/SignaturePolicy.java) | [XmlSignerTest](src/test/java/io/github/robsonkades/xmldsig/XmlSignerTest.java), [XmlInteropTest](src/test/java/io/github/robsonkades/xmldsig/XmlInteropTest.java) |
| Parsing, input size and concurrency | [XmlParser](src/main/java/io/github/robsonkades/xmldsig/XmlParser.java), [XmlLimits](src/main/java/io/github/robsonkades/xmldsig/XmlLimits.java) | [XmlLimitsTest](src/test/java/io/github/robsonkades/xmldsig/XmlLimitsTest.java) |
| UTF-8 output and escaping | [DomSerializer](src/main/java/io/github/robsonkades/xmldsig/DomSerializer.java) | [DomSerializerTest](src/test/java/io/github/robsonkades/xmldsig/DomSerializerTest.java) |
| DOM changes before signing | [DocumentCustomizer](src/main/java/io/github/robsonkades/xmldsig/DocumentCustomizer.java), [XmlMinify](src/main/java/io/github/robsonkades/xmldsig/XmlMinify.java) | [DocumentCustomizerTest](src/test/java/io/github/robsonkades/xmldsig/DocumentCustomizerTest.java), [XmlMinifyTest](src/test/java/io/github/robsonkades/xmldsig/XmlMinifyTest.java) |
| Fiscal layouts | [Sample XML](src/test/resources/fiscal) | [FiscalDocumentSigningTest](src/test/java/io/github/robsonkades/xmldsig/FiscalDocumentSigningTest.java) |

The six fiscal samples are small structural fixtures. They use a disposable PKCS#12 keystore
at `src/test/resources/test-keystore.p12` with alias `test` and password `changeit`.
Use synthetic or anonymized input for new cases. Keep production keys, credentials and
customer data out of tests, logs and pull requests.

## Make a focused change

- Keep the change focused. Follow [.editorconfig](.editorconfig) and the surrounding Java style.
  Explain the reason for a change in the PR and document observable behavior in Javadoc.
- Add regression coverage for behavior changes. Never weaken, disable or delete a test to make
  a change pass. If the expected behavior is wrong, explain the conflict in the PR.
- Preserve signed bytes when changing parsing, canonicalization or serialization. Check byte,
  string and stream results with representative input. Include verification after a fresh parse
  and a case that changes the referenced data.
- Check both successful and failed calls when changing concurrency or I/O. A failed operation
  must release its slot. Caller-owned streams must stay open.
- Keep dependencies small. The library declares Santuario and JSpecify directly. Discuss new
  dependencies in an issue first and check both the Maven graph and the module descriptor.
- Support performance claims with [comparable JMH runs](benchmarks/README.md#measure-throughput-and-allocation).
  The short CI run checks execution only.

## Generate Javadoc

```sh
mvn javadoc:javadoc "-Dmaven.javadoc.failOnWarnings=true"
```

Open `target/site/apidocs/index.html` for the public API. The `package` phase also attaches
`target/xmldsig-<version>-javadoc.jar`. Keep links and code examples in sync with the
[package overview](src/main/java/io/github/robsonkades/xmldsig/package-info.java), both
[English](README.md) and [Brazilian Portuguese](README.pt-BR.md) READMEs and the [integration guide](docs/USAGE.md).

## Check the packaged module

ModiTect injects [module-info.java](src/main/moditect/module-info.java) during `package`.
IDEs and Surefire run the white-box tests on the classpath. When changing the public API or
dependencies, also try a named consumer with the [module path setup](docs/USAGE.md#use-the-module-path).

```sh
jar --describe-module --file target/xmldsig-1.0.0-SNAPSHOT.jar
```

Use the version from the root POM if the project version changes. The benchmark project
depends on `xmldsig` at its own project version. Keep the two POM versions in sync when
preparing a combined build.

## Open a pull request

1. Target `master` and fill out the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
   Link any related issue and describe the problem, the change and its effect on existing callers.
2. For code changes, run the combined build and the [benchmark smoke test](benchmarks/README.md#build-and-check-the-fixtures).
   The [Build workflow](.github/workflows/maven.yml) also compares the packaged library classes.
   For documentation-only edits, preview the affected pages and follow their links.
3. Report the checks you ran and explain any you could not run. Distinguish local signature tests
   from validation against a schema or a fiscal authority.
4. Review the diff for unrelated changes, generated files, credentials and customer data.
   Use English commit messages with the existing prefixes (`feat:`, `fix:`, `docs:`, `build:`, `perf:` or `chore:`).

## Release notes for maintainers

The [snapshot workflow](.github/workflows/snapshot.yml) publishes the library from `master`.
The manual [release workflow](.github/workflows/release.yml) runs on an existing version tag,
submits the signed artifacts for validation and creates a GitHub draft. See the
[release guide](RELEASING.md) for credentials, rehearsal, review and recovery.

By contributing you agree to license your contributions under the [Apache License 2.0](LICENSE).
