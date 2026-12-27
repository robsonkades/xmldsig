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

/**
 * Reports the outcome of {@link XmlSigner#verifyIntegrity(byte[])}.
 *
 * <p>Use {@link #valid()} for control flow. A successful check confirms that the signature
 * meets the structural policy and verifies with the embedded key. Certificate trust and
 * the contents of unrelated elements are outside the scope of this check.
 *
 * @param valid  whether the signature satisfies the policy and verifies cryptographically
 * @param detail {@code "OK"} on success or a human-readable reason for rejection
 */
public record VerificationResult(boolean valid, String detail) {

    /** Shared result for checks that pass both policy and signature validation. */
    private static final VerificationResult OK = new VerificationResult(true, "OK");

    /**
     * Returns the successful outcome without allocating a result for each document.
     *
     * @return the shared success result
     */
    static VerificationResult ok() {
        return OK;
    }

    /**
     * Records why verification rejected a document.
     *
     * @param detail explanation of the failed check
     * @return an invalid result carrying the supplied detail
     */
    static VerificationResult invalid(String detail) {
        return new VerificationResult(false, detail);
    }
}
