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

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

/**
 * Holds a signing key and its X.509 certificate chain in leaf-first order.
 * The constructor takes an immutable snapshot of the list and retains the supplied
 * key and certificate objects. The caller is responsible for supplying a matching pair.
 *
 * <p>Loading a key from a PKCS#12 store may require decryption. Load it once and reuse
 * the resulting {@link XmlSigner} for documents signed with the same certificate.
 * The signer embeds only the {@linkplain #leafCertificate() leaf certificate}.
 *
 * @param privateKey       signing key, which may be a handle supplied by a PKCS#11 provider
 * @param certificateChain nonempty certificate chain with the signing certificate first
 * @param alias            source keystore alias, or {@code null} if unknown
 */
public record SigningCredential(PrivateKey privateKey, List<X509Certificate> certificateChain, @Nullable String alias) {

    /**
     * Takes a snapshot of the certificate list, preserving its order.
     *
     * @param privateKey       the signing key
     * @param certificateChain the leaf certificate followed by any issuing certificates
     * @param alias            keystore alias, or {@code null} if unavailable
     * @throws NullPointerException if the key, list or any list element is {@code null}
     * @throws CredentialException if the list is empty
     */
    public SigningCredential {
        Objects.requireNonNull(privateKey, "privateKey must not be null");
        Objects.requireNonNull(certificateChain, "certificateChain must not be null");
        certificateChain = List.copyOf(certificateChain);
        if (certificateChain.isEmpty()) {
            throw new CredentialException("certificateChain must contain at least the leaf certificate");
        }
    }

    /**
     * Returns the leaf (end-entity) certificate. Never {@code null}.
     *
     * @return the first certificate of {@link #certificateChain()}
     */
    public X509Certificate leafCertificate() {
        return certificateChain.getFirst();
    }

    /**
     * Best-effort detection of a hardware-backed key (A3 token/HSM via PKCS#11).
     *
     * <p>This heuristic only checks whether the key exposes RSA CRT parameters. A software
     * provider can also hide them. Size any concurrency limit using the actual provider and
     * token. A single-session token may serialize signing calls.
     *
     * @return {@code true} if the private key looks hardware-backed (no RSA CRT parameters)
     */
    public boolean isLikelyHardwareKey() {
        return !(privateKey instanceof RSAPrivateCrtKey);
    }

    /**
     * Loads the first key entry in the keystore's enumeration order.
     * The selected entry must contain a private key and an X.509 certificate.
     * If it does not, loading fails without trying later entries. To select a particular
     * certificate, use {@link #fromKeyStore(KeyStore, char[], String)}.
     *
     * @param keyStore    the loaded keystore
     * @param keyPassword password protecting the key entry, owned by the caller
     * @return the signing material and the selected alias
     * @throws CredentialException if the store is {@code null}, contains no key entries
     *         or the selected entry cannot supply the required material
     */
    public static SigningCredential fromKeyStore(KeyStore keyStore, char[] keyPassword) {
        return fromKeyStore(keyStore, keyPassword, null);
    }

    /**
     * Loads a private key and its X.509 certificates from a keystore.
     * A missing or blank alias selects the first key entry in enumeration order.
     * When the store supplies no chain, the entry's single X.509 certificate suffices.
     *
     * <p>The caller retains ownership of {@code keyPassword} and can clear the array after use.
     *
     * @param keyStore    the loaded keystore
     * @param keyPassword password protecting the private key
     * @param alias       alias to use, or {@code null} or blank for automatic selection
     * @return the credential with the resolved alias
     * @throws CredentialException if the store is {@code null}, the alias cannot be resolved,
     *         the key cannot be recovered or the entry lacks a private key or X.509 certificate
     */
    public static SigningCredential fromKeyStore(KeyStore keyStore, char[] keyPassword, @Nullable String alias) {
        if (keyStore == null) {
            throw new CredentialException("KeyStore must not be null");
        }
        try {
            String resolvedAlias = resolveAlias(keyStore, alias);
            Key key = keyStore.getKey(resolvedAlias, keyPassword);
            if (!(key instanceof PrivateKey privateKey)) {
                throw new CredentialException("No private key found for alias '" + resolvedAlias + "'");
            }
            List<X509Certificate> chain = certificateChainForAlias(keyStore, resolvedAlias);
            if (chain.isEmpty()) {
                throw new CredentialException("No X509 certificate found for alias '" + resolvedAlias + "'");
            }
            return new SigningCredential(privateKey, chain, resolvedAlias);
        } catch (GeneralSecurityException ex) {
            throw new CredentialException("Unable to load XML signing material", ex);
        }
    }

    /**
     * Resolves an explicit alias or selects the first entry classified as a key by the store.
     *
     * @param keyStore loaded store to query
     * @param alias    requested alias, or {@code null} or blank to use the first key entry
     * @return the alias to use for both key and certificate lookup
     * @throws KeyStoreException if the keystore cannot be queried
     * @throws CredentialException if the requested alias is missing or no key entry is available
     */
    private static String resolveAlias(KeyStore keyStore, @Nullable String alias) throws KeyStoreException {
        if (alias != null && !alias.isBlank()) {
            if (!keyStore.containsAlias(alias)) {
                throw new CredentialException("Keystore does not contain alias '" + alias + "'");
            }
            return alias;
        }
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String candidate = aliases.nextElement();
            if (keyStore.isKeyEntry(candidate)) {
                return candidate;
            }
        }
        throw new CredentialException("No key entries found in keystore");
    }

    /**
     * Collects the X.509 entries in provider order. A missing or empty chain triggers
     * a lookup of the single certificate associated with the alias.
     *
     * @param keyStore loaded store holding the signing material
     * @param alias    resolved key alias
     * @return an immutable list, empty when no X.509 certificate was found
     * @throws KeyStoreException if the store cannot supply the chain or certificate
     */
    private static List<X509Certificate> certificateChainForAlias(
            KeyStore keyStore,
            String alias
    ) throws KeyStoreException {
        Certificate[] chain = keyStore.getCertificateChain(alias);
        if (chain == null || chain.length == 0) {
            Certificate single = keyStore.getCertificate(alias);
            return (single instanceof X509Certificate x509) ? List.of(x509) : List.of();
        }
        List<X509Certificate> certificates = new ArrayList<>(chain.length);
        for (Certificate certificate : chain) {
            if (certificate instanceof X509Certificate x509) {
                certificates.add(x509);
            }
        }
        return List.copyOf(certificates);
    }
}
