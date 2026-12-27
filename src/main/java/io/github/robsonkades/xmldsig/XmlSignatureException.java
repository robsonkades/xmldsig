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

import java.io.Serial;

/**
 * Indicates that XML processing, signing or verification could not complete.
 * Examples include malformed or oversized input, a missing signing target, I/O failures
 * and errors reported by the signature provider.
 *
 * <p>When verification detects a policy violation or a digest or signature mismatch,
 * it returns an invalid {@link VerificationResult}. Exceptions thrown by a
 * {@link DocumentCustomizer} propagate unchanged.
 *
 * @see XmlSigner#verifyIntegrity(byte[])
 */
public final class XmlSignatureException extends RuntimeException {

    /** Serialization identifier for this exception. */
    @Serial
    private static final long serialVersionUID = 4196064448805719012L;

    /**
     * Creates the exception with a detail message.
     *
     * @param message the detail message
     */
    public XmlSignatureException(String message) {
        super(message);
    }

    /**
     * Creates the exception with a detail message and the underlying cause.
     *
     * @param message the detail message
     * @param cause   the underlying failure
     */
    public XmlSignatureException(String message, Throwable cause) {
        super(message, cause);
    }
}
