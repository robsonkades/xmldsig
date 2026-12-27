package io.github.robsonkades.xmldsig;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Checks byte ceilings, shared concurrency limits and isolation across simultaneous
 * operations. The fixtures exercise success and failure paths for each input form.
 */
class XmlLimitsTest {
    /** XML containing characters that need two, three and four bytes in UTF-8. */
    private static final String SAMPLE = "<doc><item Id=\"one\">ação € 𝄞</item></doc>";
    /** Credential reused by signers with different input and concurrency limits. */
    private static SigningCredential credential;

    /**
     * Loads the disposable PKCS#12 key and its X.509 certificate chain once for the suite.
     *
     * @throws Exception if the fixture or its signing material cannot be loaded
     */
    @BeforeAll
    static void loadCredential() throws Exception {
        char[] password = "changeit".toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream input = XmlLimitsTest.class.getResourceAsStream("/test-keystore.p12")) {
            store.load(input, password);
        }
        credential = SigningCredential.fromKeyStore(store, password);
    }

    /** Checks that both limits must be strictly positive. */
    @Test
    void rejectsInvalidConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new XmlLimits(0));
        assertThrows(IllegalArgumentException.class, () -> new XmlLimits(-1, 1));
        assertThrows(IllegalArgumentException.class, () -> new XmlLimits(1, 0));
    }

    /** Uses oversized non-XML bytes to check that size rejection precedes parsing on both paths. */
    @Test
    void defaultRejectsInputOverEightMiBBeforeParsing() {
        byte[] oversized = new byte[8 * 1024 * 1024 + 1];
        var signer = XmlSigner.of(credential);
        assertTrue(assertThrows(
                XmlSignatureException.class,
                () -> signer.sign(oversized)
        ).getMessage().contains("maxInputBytes"));
        assertTrue(assertThrows(
                XmlSignatureException.class,
                () -> XmlSigner.verifyIntegrity(oversized)
        ).getMessage().contains("maxInputBytes"));
    }

    /** Checks exact and one-byte-short limits separately for the original and signed UTF-8 inputs. */
    @Test
    void enforcesUtf8BytesIncludingTheSignedEnvelope() {
        byte[] input = SAMPLE.getBytes(UTF_8);
        XmlSigner exact = XmlSigner.of(credential, new XmlLimits(input.length, 1));
        byte[] signed = exact.sign(input);
        assertArrayEquals(signed, exact.sign(SAMPLE).getBytes(UTF_8));
        XmlSigner tight = XmlSigner.of(credential, new XmlLimits(input.length - 1, 1));
        assertThrows(XmlSignatureException.class, () -> tight.sign(SAMPLE));
        assertThrows(XmlSignatureException.class, () -> tight.sign(input, doc -> fail("unexpected customization")));
        String result = new String(signed, UTF_8);
        XmlLimits valid = new XmlLimits(signed.length, 1);
        assertTrue(XmlSigner.verifyIntegrity(signed, valid).valid());
        assertTrue(XmlSigner.verifyIntegrity(result, valid).valid());
        XmlLimits shortLimit = new XmlLimits(signed.length - 1, 1);
        assertThrows(XmlSignatureException.class, () -> XmlSigner.verifyIntegrity(result, shortLimit));
        assertThrows(XmlSignatureException.class, () -> XmlSigner.verifyIntegrity(signed, shortLimit));
    }

    /** Checks that one extra byte detects trailing data without running the customizer or producing output. */
    @Test
    void rejectsOverlongStreamsEvenIfThePrefixIsACompleteDocument() {
        byte[] input = SAMPLE.getBytes(UTF_8);
        XmlSigner signer = XmlSigner.of(credential, new XmlLimits(input.length, 1));
        ByteArrayInputStream longer = new ByteArrayInputStream((SAMPLE + "   ").getBytes(UTF_8));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        XmlSignatureException failure = assertThrows(
                XmlSignatureException.class,
                () -> signer.sign(longer, output, doc -> fail("unexpected customization"))
        );
        assertTrue(failure.getMessage().contains("maxInputBytes"));
        assertEquals(2, longer.available());
        assertEquals(0, output.size());
        signer.sign(new ByteArrayInputStream(input), output);
        assertTrue(XmlSigner.verifyIntegrity(output.toByteArray()).valid());
    }

    /** Exercises failure in each processing phase with only one shared slot available for the next call. */
    @Test
    void releasesAdmissionAfterEveryFailurePhase() {
        XmlLimits limits = new XmlLimits(8192, 1);
        XmlSigner signer = XmlSigner.of(credential, limits);
        assertThrows(XmlSignatureException.class, () -> signer.sign("<invalid>"));
        assertThrows(XmlSignatureException.class, () -> signer.sign("<noId/>"));
        assertThrows(
                IllegalStateException.class, () -> signer.sign(
                        SAMPLE, d -> {
                            throw new IllegalStateException("customization failed");
                        }
                )
        );
        OutputStream failure = new ByteArrayOutputStream() {
            @Override
            public void flush() throws IOException {
                throw new IOException("flush failed");
            }
        };
        assertThrows(
                XmlSignatureException.class, () ->
                        signer.sign(new ByteArrayInputStream(SAMPLE.getBytes(UTF_8)), failure)
        );
        assertThrows(XmlSignatureException.class, () -> XmlSigner.verifyIntegrity("<doc>", limits));
        assertTrue(XmlSigner.verifyIntegrity(signer.sign(SAMPLE), limits).valid());
    }

    /**
     * Blocks the final flush of one signer and checks that another signer and verification
     * share its occupied slot. A rejected call must leave its input unread.
     *
     * @throws Exception if worker synchronization fails or the admitted signing task fails
     */
    @Test
    void holdsSharedAdmissionThroughFlushAndRejectsBeforeReading() throws Exception {
        XmlLimits limits = new XmlLimits(8192, 1);
        XmlSigner signer = XmlSigner.of(credential, limits);
        XmlSigner second = XmlSigner.of(credential, limits);
        var flushing = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var output = new ByteArrayOutputStream() {
            @Override
            public void flush() throws IOException {
                flushing.countDown();
                try {
                    if (!release.await(10, SECONDS)) {
                        throw new IOException("flush timeout");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException(e);
                }
            }
        };
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<?> first = workers.submit(() ->
                    signer.sign(new ByteArrayInputStream(SAMPLE.getBytes(UTF_8)), output));
            try {
                assertTrue(flushing.await(5, SECONDS));
                var input = new ByteArrayInputStream(SAMPLE.getBytes(UTF_8));
                int bytes = input.available();
                assertThrows(
                        RejectedExecutionException.class,
                        () -> second.sign(input, OutputStream.nullOutputStream())
                );
                assertEquals(bytes, input.available());
                assertThrows(RejectedExecutionException.class, () -> XmlSigner.verifyIntegrity("<doc/>", limits));
                assertThrows(RejectedExecutionException.class, () -> second.sign(SAMPLE));
            } finally {
                release.countDown();
            }
            first.get(5, SECONDS);
        }
        assertTrue(XmlSigner.verifyIntegrity(output.toByteArray(), limits).valid());
    }

    /**
     * Starts workers together and checks each worker's identifier and text across repeated
     * successful signatures interleaved with malformed inputs.
     *
     * @param virtual whether to use virtual threads instead of daemon platform threads
     * @throws Exception if workers cannot synchronize, complete or terminate within the time limits
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void independentDocumentsAcrossConcurrentCalls(boolean virtual) throws Exception {
        int count = 16;
        var limits = new XmlLimits(8192, count);
        var signer = XmlSigner.of(credential, limits);
        var ready = new CountDownLatch(count);
        var go = new CountDownLatch(1);
        var factory = virtual ? Thread.ofVirtual().factory() : Thread.ofPlatform().daemon().factory();
        var workers = Executors.newThreadPerTaskExecutor(factory);
        var results = new ArrayList<Future<?>>();
        try {
            for (int i = 0; i < count; i++) {
                int worker = i;
                results.add(workers.submit(() -> {
                    ready.countDown();
                    assertTrue(go.await(10, SECONDS));
                    for (int round = 0; round < 10; round++) {
                        String id = "worker" + worker + "-" + round;
                        String xml = SAMPLE.replace("one", id).replace("ação", id);
                        String signed = signer.sign(xml);
                        assertTrue(signed.contains("URI=\"#" + id + "\""));
                        assertTrue(signed.contains(">" + id + " € 𝄞<"));
                        assertTrue(XmlSigner.verifyIntegrity(signed, limits).valid());
                        assertThrows(XmlSignatureException.class, () -> signer.sign("<broken>"));
                    }
                    return null;
                }));
            }
            assertTrue(ready.await(10, SECONDS));
            go.countDown();
            long deadline = System.nanoTime() + SECONDS.toNanos(20);
            for (var result : results) {
                result.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            }
        } finally {
            go.countDown();
            workers.shutdownNow();
            assertTrue(workers.awaitTermination(10, SECONDS));
        }
    }

    /**
     * Retains large results from simultaneous calls and verifies their original identifiers
     * and signatures after other calls have had a chance to reuse scratch storage.
     *
     * @throws Exception if concurrent signing fails or exceeds the time limit
     */
    @Test
    void concurrentLargeOutputsAreIndependentAndSurviveSubsequentCalls() throws Exception {
        var signer = XmlSigner.of(credential);
        var ready = new CountDownLatch(8);
        var results = new ArrayList<Future<byte[]>>();
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 8; i++) {
                String id = "item-" + i;
                byte[] input = SAMPLE.replace("one", id).replace("ação", id.repeat(32_000)).getBytes(UTF_8);
                results.add(workers.submit(() -> {
                    ready.countDown();
                    assertTrue(ready.await(10, SECONDS));
                    return signer.sign(input);
                }));
            }
            for (int i = 0; i < results.size(); i++) {
                byte[] signed = results.get(i).get(15, SECONDS);
                assertTrue(new String(signed, UTF_8).contains("URI=\"#item-" + i + "\""));
                assertTrue(XmlSigner.verifyIntegrity(signed).valid());
            }
        }
    }
}
