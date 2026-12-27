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
 * Indicates that a signing credential could not be created, loaded or encoded.
 * Typical causes include a missing alias, an incorrect key password, an empty certificate
 * chain or a failure to encode the leaf certificate when creating an {@link XmlSigner}.
 *
 * @see SigningCredential#fromKeyStore(java.security.KeyStore, char[], String)
 */
public final class CredentialException extends RuntimeException {

    /** Serialization identifier for this exception. */
    @Serial
    private static final long serialVersionUID = 3746923476829840508L;

    /**
     * Creates the exception with a detail message.
     *
     * @param message the detail message
     */
    public CredentialException(String message) {
        super(message);
    }

    /**
     * Creates the exception with a detail message and the underlying cause.
     *
     * @param message the detail message
     * @param cause   the underlying failure
     */
    public CredentialException(String message, Throwable cause) {
        super(message, cause);
    }
}
