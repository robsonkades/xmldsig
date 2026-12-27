package io.github.robsonkades.xmldsig;

import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/**
 * Exercises a shared {@link XmlSigner} with repeated minification and signing of
 * the NF-e test fixture. A preliminary round trip verifies the fixture before workers
 * start. The process reports cumulative throughput and propagates worker failures.
 *
 * <p>Configure the run with JVM system properties.
 * <ul>
 *   <li>{@code threads} sets the positive worker count and defaults to the number
 *       of processors available to the JVM.</li>
 *   <li>{@code durationSeconds} sets the run duration. The default of zero runs
 *       until interrupted or a worker fails.</li>
 *   <li>{@code virtual=true} selects virtual threads. The default uses daemon
 *       platform threads.</li>
 * </ul>
 */
public class XmlSignerLoadGenerator {

    /** Password for the disposable PKCS#12 test fixture. */
    private static final char[] PASSWORD = "changeit".toCharArray();

    /**
     * Loads the test credential, validates the sample and runs workers until completion
     * or failure. The final count excludes the preliminary signature.
     *
     * @throws IllegalArgumentException if the worker count or duration is invalid
     * @throws ArithmeticException if the duration cannot be represented in nanoseconds
     * @throws Exception if setup, execution or worker termination fails
     */
    static void main() throws Exception {
        int threads = intProperty("threads", Runtime.getRuntime().availableProcessors());
        long durationSeconds = longProperty("durationSeconds", 0);

        if (threads <= 0 || durationSeconds < 0) {
            throw new IllegalArgumentException("threads must be positive and durationSeconds non-negative");
        }
        long duration = Math.multiplyExact(durationSeconds, 1_000_000_000L);
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = XmlSignerLoadGenerator.class.getResourceAsStream("/test-keystore.p12")) {
            keyStore.load(in, PASSWORD);
        }

        var signer = XmlSigner.of(SigningCredential.fromKeyStore(keyStore, PASSWORD));
        var minify = XmlMinify.minify();
        byte[] resource = resource("/fiscal/nfe.xml");
        if (!XmlSigner.verifyIntegrity(signer.sign(resource, minify)).valid()) {
            throw new IllegalStateException("Invalid load fixture");
        }

        LongAdder totalSigned = new LongAdder();
        var factory = Boolean.getBoolean("virtual")
                ? Thread.ofVirtual().name("signer-", 0).factory()
                : Thread.ofPlatform().daemon().name("signer-", 0).factory();
        var workers = Executors.newThreadPerTaskExecutor(factory);
        var completed = new ExecutorCompletionService<Void>(workers, new ArrayBlockingQueue<>(threads));
        long start = System.nanoTime();
        try {
            for (int i = 0; i < threads; i++) {
                completed.submit(() -> {
                    while (!Thread.currentThread().isInterrupted()
                            && (duration == 0 || System.nanoTime() - start < duration)) {
                        signer.sign(resource, minify);
                        totalSigned.increment();
                    }
                    return null;
                });
            }
            int pending = threads;
            while (pending > 0) {
                var result = completed.poll(2, TimeUnit.SECONDS);
                if (result != null) {
                    result.get(); // fail the process if any worker failed
                    pending--;
                } else {
                    double elapsed = (System.nanoTime() - start) / 1_000_000_000.0;
                    long signed = totalSigned.sum();
                    System.out.printf("signed=%,d  average=%,.0f/s%n", signed, signed / elapsed);
                    if (duration > 0 && System.nanoTime() - start - duration > TimeUnit.SECONDS.toNanos(10)) {
                        throw new IllegalStateException("Workers did not finish after the load interval");
                    }
                }
            }
            if (totalSigned.sum() == 0) {
                throw new IllegalStateException("No signatures completed");
            }
            System.out.printf("Done. Total signed: %d%n", totalSigned.sum());
        } finally {
            workers.shutdownNow();
            if (!workers.awaitTermination(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Workers did not terminate");
            }
        }
    }

    /**
     * Reads a decimal integer property after trimming surrounding whitespace.
     *
     * @param name         JVM system property
     * @param defaultValue fallback for missing or blank values
     * @return the configured integer or the fallback
     * @throws NumberFormatException if the supplied value cannot be parsed as an integer
     */
    private static int intProperty(String name, int defaultValue) {
        String value = System.getProperty(name);
        return (value != null && !value.isBlank()) ? Integer.parseInt(value.trim()) : defaultValue;
    }

    /**
     * Reads a decimal long property after trimming surrounding whitespace.
     *
     * @param name         JVM system property
     * @param defaultValue fallback for missing or blank values
     * @return the configured long or the fallback
     * @throws NumberFormatException if the supplied value cannot be parsed as a long
     */
    private static long longProperty(String name, long defaultValue) {
        String value = System.getProperty(name);
        return (value != null && !value.isBlank()) ? Long.parseLong(value.trim()) : defaultValue;
    }

    /**
     * Loads the complete XML fixture once for reuse by all workers.
     *
     * @param path absolute classpath resource name
     * @return original resource bytes
     * @throws IOException if the fixture is missing or cannot be read
     */
    private static byte[] resource(String path) throws IOException {
        try (InputStream in = XmlSignerLoadGenerator.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IOException("Missing test resource " + path);
            }
            return in.readAllBytes();
        }
    }
}
