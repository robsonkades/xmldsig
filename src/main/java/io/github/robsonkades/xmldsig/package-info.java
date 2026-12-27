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

/**
 * Signs Brazilian fiscal XML documents and checks the integrity of embedded signatures.
 * The test suite exercises small NF-e, NFC-e, CT-e, MDF-e, NF-e event and national NFS-e
 * samples. Applications must check fiscal schema and business rules separately.
 *
 * <h2>Sign and verify a document</h2>
 * <p>Given a loaded {@link java.security.KeyStore}, its key password and a UTF-8 XML document,
 * create one {@link io.github.robsonkades.xmldsig.XmlSigner} per certificate. Reuse the signer
 * across requests. Pass the same {@link io.github.robsonkades.xmldsig.XmlLimits} instance to
 * verification to share the concurrency limit with signing.
 *
 * <pre>{@code
 * SigningCredential credential = SigningCredential.fromKeyStore(keyStore, keyPassword);
 * XmlLimits limits = new XmlLimits(16L * 1024 * 1024, 4);
 * XmlSigner signer = XmlSigner.of(credential, limits);
 *
 * byte[] signed = signer.sign(xmlBytes);
 * VerificationResult result = XmlSigner.verifyIntegrity(signed, limits);
 * if (!result.valid()) {
 *     throw new IllegalStateException(result.detail());
 * }
 * }</pre>
 *
 * <p>Place the element to sign directly under the root and give it a unique {@code Id}.
 * The signer picks the first element with that attribute after any
 * {@link io.github.robsonkades.xmldsig.DocumentCustomizer} has run. For example,
 * {@link io.github.robsonkades.xmldsig.XmlMinify#minify()} removes structural whitespace
 * before the digest is computed. Only use it when the removed whitespace is insignificant.
 *
 * <p>The default input limit is 8 MiB per operation. The example above allows up to 16 MiB
 * and four simultaneous operations. Allow room for the signature when verifying a result.
 *
 * <h2>Interpreting results</h2>
 * <p>A valid {@link io.github.robsonkades.xmldsig.VerificationResult} covers the referenced
 * element and the signature verified with the embedded certificate. The application remains
 * responsible for establishing certificate trust and using the referenced data.
 *
 * <p>Loading signing material can raise {@link io.github.robsonkades.xmldsig.CredentialException}.
 * Parsing and signature processing failures can raise
 * {@link io.github.robsonkades.xmldsig.XmlSignatureException}. When all shared slots are in use,
 * the operation throws {@link java.util.concurrent.RejectedExecutionException} before reading input.
 */
@NullMarked
package io.github.robsonkades.xmldsig;

import org.jspecify.annotations.NullMarked;
