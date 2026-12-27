# Releasing xmldsig

Both workflows use Temurin 25 and the [Maven Wrapper](.mvn/wrapper/maven-wrapper.properties).
They publish only `io.github.robsonkades:xmldsig`. The benchmarks stay in the repository.

| Workflow | Trigger | Result |
| --- | --- | --- |
| [Publish snapshot](.github/workflows/snapshot.yml) | Push to `master` or manual run on `master` | A development build in Central Portal Snapshots |
| [Prepare release](.github/workflows/release.yml) | Manual run on an existing stable tag such as `v1.0.0` | A validated deployment awaiting approval on Maven Central and a draft GitHub release |

## Configure publishing once

1. Confirm access to the [Central Portal namespace](https://central.sonatype.org/register/namespace/)
   `io.github.robsonkades`. Enable [snapshot publishing](https://central.sonatype.org/publish/publish-portal-snapshots/)
   for the namespace and generate a [Portal token](https://central.sonatype.org/publish/generate-portal-token/).
2. Add the two Central credentials to GitHub Actions repository secrets. Both workflows use them.
3. Configure the GitHub environment `release`. Restrict deployments to trusted tags matching `v*`
   and add the signing secrets there. Arrange for the [public signing key](https://central.sonatype.org/publish/requirements/gpg/)
   to be available for validation.

| Secret | Value |
| --- | --- |
| `CENTRAL_USERNAME` | Username from the Central Portal token |
| `CENTRAL_PASSWORD` | Password from the same token |
| `MAVEN_GPG_KEY` | ASCII-armored private signing key with its header, footer and line breaks |
| `MAVEN_GPG_PASSPHRASE` | Passphrase for the signing key |

The release workflow also accepts the former `MAVEN_GPG_PRIVATE_KEY` secret when `MAVEN_GPG_KEY` is absent.
The snapshot workflow uses only the Central token. Keep credentials out of the source tree and build logs.

## Development snapshots

Keep the version in [pom.xml](pom.xml), [benchmarks/pom.xml](benchmarks/pom.xml) and
[benchmarks/reactor.xml](benchmarks/reactor.xml) aligned, for example `1.0.0-SNAPSHOT`.
The snapshot workflow requires `X.Y.Z-SNAPSHOT`. It verifies the library and benchmarks together
before deploying the root project with the `central-snapshots` server ID.

To consume a published snapshot, add the following repository under `project` in the consuming
application's POM, along with the [snapshot dependency](README.md#quick-start). Run `mvn -U verify`
to check for an updated build.

```xml
<repositories>
  <repository>
    <id>central-snapshots</id>
    <url>https://central.sonatype.com/repository/maven-snapshots/</url>
    <releases><enabled>false</enabled></releases>
    <snapshots><enabled>true</enabled></snapshots>
  </repository>
</repositories>
```

## Verify a stable release locally

Run `bash ./mvnw -B -ntp -f benchmarks/reactor.xml clean verify` from the root or use
`.\mvnw.cmd` in PowerShell. This build requires no publishing secrets.

For a signed rehearsal, work in a disposable checkout. Set the stable version in the root POM,
set its SCM tag to `v1.0.0` and supply the two `MAVEN_GPG_*` variables through your local secret
manager. Use the same version as the candidate tag. The commands below assume the initial version.

```sh
bash ./mvnw -B -ntp org.codehaus.mojo:versions-maven-plugin:2.22.0:set -DnewVersion=1.0.0 -DgenerateBackupPoms=false
sed -i 's|<tag>HEAD</tag>|<tag>v1.0.0</tag>|' pom.xml
bash ./mvnw -B -ntp -Prelease clean deploy
```

The `release` profile signs the artifacts with the [Maven GPG plugin](https://maven.apache.org/plugins/maven-gpg-plugin/sign-mojo.html)
and defaults to `central.skipUpload=true`. Maven installs the candidate locally and creates
`target/central-publishing/central-bundle.zip`. Inspect the POM, binary, sources, Javadoc,
signatures and checksums. Leave Maven's offline mode disabled so the bundling goal runs.

## Prepare a stable tag

The workflow must be present on the default branch and in the tagged revision. Review the
candidate, update [release notes](RELEASE_NOTES.md) and confirm the working tree is clean.
The example below assumes a reviewed commit with `1.0.0-SNAPSHOT` in the root POM.

```sh
git tag -a v1.0.0 -m "xmldsig 1.0.0"
git push origin v1.0.0
gh workflow run release.yml --ref v1.0.0
```

The [manual run](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
checks that the tag matches the POM version after removing the optional `-SNAPSHOT` suffix.
It rejects an existing GitHub release or draft for that tag. It changes the version and SCM
tag only in the runner workspace, leaving the development branch untouched.

The workflow sets `-Dcentral.skipUpload=false` and waits for the
[Central publishing plugin](https://central.sonatype.org/publish/publish-portal-maven/)
to report validation. Automatic publication is disabled. The [GitHub draft](https://cli.github.com/manual/gh_release_create)
uses the same three JARs, their detached signatures, `SHA256SUMS` and the reviewed notes.

## Review and publish

1. Inspect the coordinates and files in [Central Portal](https://central.sonatype.com/publishing/deployments).
   Approve the validated deployment when ready.
2. Confirm that a clean consumer resolves the stable version from Maven Central.
3. Review the [GitHub release draft](https://github.com/robsonkades/xmldsig/releases). Download all three
   JARs and `SHA256SUMS` into one directory, run `sha256sum -c SHA256SUMS` and publish the draft.
4. Set the next development version in all three POMs and update the documentation examples on `master`.

If the run stops after submission, check both destinations before retrying. If the deployment
is pending, review it before deciding whether to drop it and resubmit. If Maven Central already
published the version, complete the GitHub release from the published files. Avoid uploading the
same version again or moving its tag.
