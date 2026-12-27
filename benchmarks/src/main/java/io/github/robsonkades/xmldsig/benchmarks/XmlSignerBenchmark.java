/*
 * Copyright 2026 Robson Kades
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.github.robsonkades.xmldsig.benchmarks;

import io.github.robsonkades.xmldsig.DocumentCustomizer;
import io.github.robsonkades.xmldsig.SigningCredential;
import io.github.robsonkades.xmldsig.VerificationResult;
import io.github.robsonkades.xmldsig.XmlMinify;
import io.github.robsonkades.xmldsig.XmlSigner;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Measures signing and verification throughput with a signer shared across JMH workers.
 * The {@link #payload} parameter selects the NF-e sample, a document with 2,000 extra
 * items or a document with 1 MiB of additional text.
 *
 * <p>Trial setup loads the test credential, prepares the signed and modified inputs and
 * checks that array, string and stream signing agree. These checks run outside the timed
 * methods. The default unit is operations per second.
 *
 * <p>Build the library and benchmark together from the repository root.
 * <pre>{@code
 * mvn -f benchmarks/reactor.xml package
 * java -jar benchmarks/target/benchmarks.jar -t 4 -p payload=items -prof gc
 * }</pre>
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@State(Scope.Benchmark)
@Fork(3)
@Warmup(iterations = 5, time = 2)
@Measurement(iterations = 5, time = 2)
public class XmlSignerBenchmark {

    /** JMH fixture selector, one of {@code sample}, {@code items} or {@code text}. */
    @Param({"sample", "items", "text"})
    public String payload;

    /** Signer shared by the workers for the duration of the trial. */
    private XmlSigner signer;
    /** Reusable pre-signing whitespace and comment cleanup. */
    private DocumentCustomizer minify;
    /** Unsigned UTF-8 document for array and stream signing. */
    private byte[] nfe;
    /** Valid signature fixture prepared outside the measured operations. */
    private byte[] signedNfe;
    /** Unsigned text for measuring the string signing overload. */
    private String xml;
    /** Valid signed text for measuring the string verification overload. */
    private String signedXml;
    /** Signed document with the state code changed after signing. */
    private byte[] tampered;
    /** Destination that discards output without accumulating a response array. */
    private final OutputStream sink = OutputStream.nullOutputStream();

    /**
     * Builds the selected payload and validates the fixtures before measurement.
     * A trial fails if valid samples fail verification, modified data passes, or the
     * signing overloads produce different outputs.
     *
     * @throws Exception if the credential or sample cannot be loaded or a fixture check fails
     */
    @Setup
    public void setup() throws Exception {
        char[] password = "changeit".toCharArray();
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = resource("/test-keystore.p12")) {
            keyStore.load(in, password);
        }
        signer = XmlSigner.of(SigningCredential.fromKeyStore(keyStore, password));
        minify = XmlMinify.minify();
        try (InputStream in = resource("/nfe.xml")) {
            String sample = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            String extra = switch (payload) {
                case "sample" -> "";
                case "items" -> "<det><prod><xProd>Produto</xProd></prod></det>".repeat(2000);
                case "text" -> "<obs>" + "x".repeat(1024 * 1024) + "</obs>";
                default -> throw new IllegalArgumentException(payload);
            };
            xml = sample.replace("</infNFe>", extra + "</infNFe>");
            nfe = xml.getBytes(StandardCharsets.UTF_8);
        }
        signedNfe = signer.sign(nfe);
        signedXml = new String(signedNfe, StandardCharsets.UTF_8);
        tampered = signedXml.replace("<cUF>35</cUF>", "<cUF>36</cUF>").getBytes(StandardCharsets.UTF_8);
        if (!XmlSigner.verifyIntegrity(signedNfe).valid() || XmlSigner.verifyIntegrity(tampered).valid()
                || !XmlSigner.verifyIntegrity(signer.sign(nfe, minify)).valid()
                || !signedXml.equals(signer.sign(xml))) {
            throw new IllegalStateException("Invalid benchmark fixture " + payload);
        }
        var output = new java.io.ByteArrayOutputStream();
        signer.sign(new ByteArrayInputStream(nfe), output);
        if (!java.util.Arrays.equals(signedNfe, output.toByteArray())) {
            throw new IllegalStateException("Stream output differs for " + payload);
        }
    }

    /**
     * Measures signing an already encoded document.
     *
     * @return the signed UTF-8 document consumed by JMH
     */
    @Benchmark
    public byte[] sign() {
        return signer.sign(nfe);
    }

    /**
     * Includes DOM minification in the measured signing operation.
     *
     * @return the minified and signed UTF-8 document
     */
    @Benchmark
    public byte[] signMinified() {
        return signer.sign(nfe, minify);
    }

    /**
     * Verifies a previously signed byte array without timing signature creation.
     *
     * @return the integrity result for the valid fixture
     */
    @Benchmark
    public VerificationResult verifyIntegrity() {
        return XmlSigner.verifyIntegrity(signedNfe);
    }

    /**
     * Includes the UTF-8 conversions performed by string signing.
     *
     * @return the signed XML text
     */
    @Benchmark
    public String signString() {
        return signer.sign(xml);
    }

    /** Measures stream signing with a fresh input stream and a shared discarding output stream. */
    @Benchmark
    public void signStream() {
        signer.sign(new ByteArrayInputStream(nfe), sink);
    }

    /**
     * Includes UTF-8 encoding in the verification measurement.
     *
     * @return the integrity result for the signed text fixture
     */
    @Benchmark
    public VerificationResult verifyString() {
        return XmlSigner.verifyIntegrity(signedXml);
    }

    /**
     * Measures verification after changing a field inside the signed element.
     *
     * @return the invalid result for the modified fixture
     */
    @Benchmark
    public VerificationResult verifyTampered() {
        return XmlSigner.verifyIntegrity(tampered);
    }

    /**
     * Opens a benchmark fixture on the classpath.
     *
     * @param path absolute classpath resource name
     * @return an open stream for the caller to close
     * @throws NullPointerException if the resource is missing
     */
    private static InputStream resource(String path) {
        return Objects.requireNonNull(
                XmlSignerBenchmark.class.getResourceAsStream(path), "missing resource: " + path);
    }
}
