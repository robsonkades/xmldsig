# Measuring xmldsig

[Library](../README.md) · [Build](#build-and-check-the-fixtures) · [JMH](#measure-throughput-and-allocation) · [Load generator](#run-a-bounded-load-test)

Use JMH for repeatable comparisons of throughput and allocation. Use the load generator to
observe a shared signer under concurrent calls. Both tools use disposable test credentials.

## Build and check the fixtures

Run from the repository root with JDK 25 and Maven 3.9+. The [reactor](reactor.xml) builds
the library and benchmarks together, so the benchmark JAR contains the current checkout.
Keep the library and [benchmark POM](pom.xml) versions aligned.

```sh
mvn -B -ntp -f benchmarks/reactor.xml clean verify
java -jar benchmarks/target/benchmarks.jar -l
java -jar benchmarks/target/benchmarks.jar -f 0 -wi 0 -i 1 -r 50ms -foe true
```

The last command matches the [CI smoke test](../.github/workflows/maven.yml). It exercises
seven methods with three payloads each. It uses no forks or warmup, so discard its timing
numbers. The build also checks the library tests. CI compares the library classes in the
shaded JAR with `target/classes` before running JMH.

## What each benchmark measures

[XmlSignerBenchmark](src/main/java/io/github/robsonkades/xmldsig/benchmarks/XmlSignerBenchmark.java)
shares a signer among the workers. Trial setup loads the keystore, constructs the payload,
checks valid and modified signatures, and compares byte, text and stream outputs.

| Method | Work inside each invocation |
| --- | --- |
| `sign` | Sign the original UTF-8 bytes and return the signed bytes. |
| `signMinified` | Apply `XmlMinify` during signing and return the signed bytes. |
| `signString` | Sign a string, including conversion to and from UTF-8. |
| `signStream` | Create an input stream and sign to a discarding output stream. |
| `verifyIntegrity` | Verify the pre-signed byte array. |
| `verifyString` | Verify the pre-signed string, including UTF-8 encoding. |
| `verifyTampered` | Verify a document whose `cUF` changed after signing. |

| `payload` | Contents |
| --- | --- |
| `sample` | [NF-e fixture](src/main/resources/nfe.xml) |
| `items` | The sample plus 2,000 synthetic `det` elements under `infNFe` |
| `text` | The sample plus an `obs` element with 1 MiB of ASCII text |

## Measure throughput and allocation

The defaults are three forks, five two-second warmup iterations and five two-second
measurement iterations. To compare one and four workers on the same element-heavy input,
run both commands on the same machine and JVM.

```sh
java -jar benchmarks/target/benchmarks.jar -t 1 -p payload=items -prof gc -rf json -rff benchmarks/target/items-1.json
java -jar benchmarks/target/benchmarks.jar -t 4 -p payload=items -prof gc -rf json -rff benchmarks/target/items-4.json
```

Record the revision, JDK, JVM flags, processor, worker count, payload and JMH settings with
each result. Compare operations per second and `gc.alloc.rate.norm` (bytes per operation)
for the same method. The discarding output stream excludes network latency. Archive any
results you need before the next `clean`.

## Run a bounded load test

[XmlSignerLoadGenerator](../src/test/java/io/github/robsonkades/xmldsig/XmlSignerLoadGenerator.java)
runs on the test classpath. It checks one NF-e round trip, then repeatedly minifies and
signs the sample. It reports completed signatures and propagates worker failures.

On Windows, run the following from PowerShell.

```powershell
java "-Dvirtual=true" "-Dthreads=4" "-DdurationSeconds=2" -cp "target/test-classes;benchmarks/target/benchmarks.jar" io.github.robsonkades.xmldsig.XmlSignerLoadGenerator
```

On Linux or macOS, change the classpath separator.

```sh
java -Dvirtual=true -Dthreads=4 -DdurationSeconds=2 -cp "target/test-classes:benchmarks/target/benchmarks.jar" io.github.robsonkades.xmldsig.XmlSignerLoadGenerator
```

| JVM property | Default | Meaning |
| --- | --- | --- |
| `threads` | Available processors | Positive number of workers |
| `durationSeconds` | `0` | Zero runs until interrupted or a worker fails. Use a positive value for a bounded run. |
| `virtual` | `false` | Set to `true` to use virtual threads. Otherwise the generator uses daemon platform threads. |

The total excludes the preliminary signature. The generator exercises signing with the
fixture key. Measure hardware tokens and real I/O separately for deployment decisions.
