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

package io.github.robsonkades.xmldsig;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;

import org.jspecify.annotations.Nullable;

/**
 * Limits input bytes per document and optionally bounds synchronous operations in progress.
 * Share one instance across signers and verification calls to enforce a combined limit.
 * Separate instances have independent concurrency limits.
 *
 * <p>Signing counts the original input before customization. Verification counts the entire
 * signed document, so allow room for the signature. Strings count by their UTF-8 size.
 * A stream may consume one extra byte to detect overflow. This limit applies only to input bytes.
 * DOM size, customizer allocations and output size can all exceed it.
 *
 * <p>Exceeding the byte limit raises {@link XmlSignatureException}. At the concurrency limit,
 * a new call throws {@link RejectedExecutionException} before reading the input. Admitted
 * operations occupy a slot through completion, including the final output flush.
 *
 * @see XmlSigner#of(SigningCredential, XmlLimits)
 * @see XmlSigner#verifyIntegrity(byte[], XmlLimits)
 */
public final class XmlLimits {

    /**
     * Default per-document input ceiling of 8 MiB. The caller controls batch concurrency.
     */
    public static final XmlLimits DEFAULT = new XmlLimits(8 * 1024 * 1024);

    /** Inclusive byte ceiling for each input. */
    final long maxInputBytes;
    /** Shared operation slots, or {@code null} when only input size is limited. */
    private final @Nullable Semaphore permits;

    /**
     * Limits input bytes when the caller already bounds concurrent work.
     *
     * @param maxInputBytes positive maximum size of one input in bytes
     * @throws IllegalArgumentException if {@code maxInputBytes} is less than one
     */
    public XmlLimits(long maxInputBytes) {
        this.maxInputBytes = requirePositive(maxInputBytes);
        this.permits = null;
    }

    /**
     * Limits both input size and concurrent operations sharing this instance.
     *
     * @param maxInputBytes           positive maximum size of one input in bytes
     * @param maxConcurrentOperations positive number of operations allowed in flight
     * @throws IllegalArgumentException if either limit is less than one
     */
    public XmlLimits(long maxInputBytes, int maxConcurrentOperations) {
        this.maxInputBytes = requirePositive(maxInputBytes);
        if (maxConcurrentOperations < 1) {
            throw new IllegalArgumentException("maxConcurrentOperations must be positive");
        }
        this.permits = new Semaphore(maxConcurrentOperations);
    }

    /**
     * Validates the shared byte limit constraint for both constructors.
     *
     * @param value requested input ceiling in bytes
     * @return the validated ceiling
     * @throws IllegalArgumentException if the value is less than one
     */
    private static long requirePositive(long value) {
        if (value < 1) {
            throw new IllegalArgumentException("maxInputBytes must be positive");
        }
        return value;
    }

    /**
     * Reserves a slot without waiting when concurrency is limited.
     * Pair each successful call with {@link #exit()} in a {@code finally} block.
     *
     * @throws RejectedExecutionException if all slots are occupied
     */
    void enter() {
        if (permits != null && !permits.tryAcquire()) {
            throw new RejectedExecutionException("XML concurrency limit reached");
        }
    }

    /** Returns the slot held by a completed or failed operation, if admission is enabled. */
    void exit() {
        if (permits != null) {
            permits.release();
        }
    }

    /**
     * Checks a known or accumulated input size against the inclusive ceiling.
     *
     * @param bytes number of input bytes
     * @throws XmlSignatureException if the byte count exceeds the limit
     */
    void checkSize(long bytes) {
        if (bytes > maxInputBytes) {
            throw tooLarge();
        }
    }

    /**
     * Builds the same size diagnostic for arrays, strings and bounded streams.
     *
     * @return a failure identifying the configured byte limit
     */
    XmlSignatureException tooLarge() {
        return new XmlSignatureException("XML input exceeds maxInputBytes=" + maxInputBytes);
    }

    /**
     * Checks the UTF-8 size of the input before allocating the encoded array.
     * Counts individual characters only when the UTF-16 length alone cannot settle the check.
     *
     * @param xml document to encode
     * @return the document encoded as UTF-8
     * @throws XmlSignatureException if the input is {@code null}, blank or too large
     */
    byte[] encode(String xml) {
        if (xml == null || xml.isEmpty()) {
            throw new XmlSignatureException("XML must not be null or empty");
        }
        checkSize(xml.length());
        // Only count when UTF-8 expansion could cross the limit. Match getBytes' replacement
        // of isolated UTF-16 surrogates with a single question mark.
        if (xml.length() * 3L > maxInputBytes) {
            long bytes = xml.length();
            for (int i = 0; i < xml.length(); i++) {
                char c = xml.charAt(i);
                if (Character.isHighSurrogate(c) && i + 1 < xml.length()
                        && Character.isLowSurrogate(xml.charAt(i + 1))) {
                    bytes += 2;
                    i++;
                } else if (!Character.isSurrogate(c)) {
                    bytes += c < 0x80 ? 0 : c < 0x800 ? 1 : 2;
                }
                checkSize(bytes);
            }
        }
        if (xml.isBlank()) {
            throw new XmlSignatureException("XML must not be null or empty");
        }
        return xml.getBytes(StandardCharsets.UTF_8);
    }
}
