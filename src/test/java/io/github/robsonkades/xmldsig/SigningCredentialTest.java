package io.github.robsonkades.xmldsig;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Covers credential construction, certificate list ownership and key selection from a PKCS#12 store. */
class SigningCredentialTest {

    /** Password for the disposable PKCS#12 test fixture. */
    private static final char[] PASSWORD = "changeit".toCharArray();

    /** Software key for the constructor and hardware-key heuristic tests. */
    private static PrivateKey key;
    /** Leaf certificate corresponding to the test key. */
    private static X509Certificate certificate;

    /**
     * Reads the fixture's key and certificate directly for use as independent expectations.
     *
     * @throws Exception if the fixture or its key cannot be loaded
     */
    @BeforeAll
    static void loadMaterial() throws Exception {
        KeyStore keyStore = loadKeyStore();
        key = (PrivateKey) keyStore.getKey("test", PASSWORD);
        certificate = (X509Certificate) keyStore.getCertificate("test");
    }

    /**
     * Opens a fresh instance of the test keystore.
     *
     * @return loaded PKCS#12 store containing the {@code test} alias
     * @throws Exception if the keystore cannot be created or read
     */
    private static KeyStore loadKeyStore() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = SigningCredentialTest.class.getResourceAsStream("/test-keystore.p12")) {
            keyStore.load(in, PASSWORD);
        }
        return keyStore;
    }

    /** Checks key identity, certificate order and alias retention for direct construction. */
    @Test
    @DisplayName("builds a credential from a private key and certificate chain")
    void buildsValidCredential() {
        SigningCredential credential = new SigningCredential(key, List.of(certificate), "test");

        assertSame(key, credential.privateKey());
        assertEquals(List.of(certificate), credential.certificateChain());
        assertEquals("test", credential.alias());
    }

    /** Checks the required key independently of certificate list validation. */
    @Test
    @DisplayName("rejects a null private key")
    void rejectsNullPrivateKey() {
        assertThrows(
                NullPointerException.class,
                () -> new SigningCredential(null, List.of(certificate), "test")
        );
    }

    /** Checks that a missing list fails before a leaf certificate can be requested. */
    @Test
    @DisplayName("rejects a null certificate chain")
    void rejectsNullChain() {
        assertThrows(
                NullPointerException.class,
                () -> new SigningCredential(key, null, "test")
        );
    }

    /** Distinguishes an empty chain from a missing list by its exception type. */
    @Test
    @DisplayName("rejects an empty certificate chain with CredentialException")
    void rejectsEmptyChain() {
        assertThrows(
                CredentialException.class,
                () -> new SigningCredential(key, List.of(), "test")
        );
    }

    /** Checks that the accessor prevents callers from extending the stored chain. */
    @Test
    @DisplayName("exposes the certificate chain as an immutable list")
    void chainIsImmutable() {
        SigningCredential credential = new SigningCredential(key, List.of(certificate), "test");

        assertThrows(
                UnsupportedOperationException.class,
                () -> credential.certificateChain().add(certificate)
        );
    }

    /** Mutates the caller's list to check that the credential owns a snapshot. */
    @Test
    @DisplayName("defensively copies the certificate chain at construction")
    void defensivelyCopiesChain() {
        List<X509Certificate> mutable = new ArrayList<>();
        mutable.add(certificate);
        SigningCredential credential = new SigningCredential(key, mutable, "test");

        mutable.clear();

        assertEquals(1, credential.certificateChain().size());
    }

    /** Checks that the accessor retains the identity of the supplied leaf certificate. */
    @Test
    @DisplayName("leafCertificate returns the first certificate in the chain")
    void leafCertificateIsFirst() {
        SigningCredential credential = new SigningCredential(key, List.of(certificate), "test");

        assertSame(certificate, credential.leafCertificate());
    }

    /** Exercises the hardware heuristic with the software RSA key from the fixture. */
    @Test
    @DisplayName("isLikelyHardwareKey is false for a software RSA key")
    void softwareKeyIsNotHardware() {
        SigningCredential credential = new SigningCredential(key, List.of(certificate), "test");

        assertFalse(credential.isLikelyHardwareKey());
    }

    /**
     * Checks that automatic selection resolves the fixture alias and its expected certificate.
     *
     * @throws Exception if the keystore cannot be loaded
     */
    @Test
    @DisplayName("fromKeyStore loads the credential from an existing alias")
    void fromKeyStoreLoadsAlias() throws Exception {
        SigningCredential credential = SigningCredential.fromKeyStore(loadKeyStore(), PASSWORD);

        assertEquals("test", credential.alias());
        assertEquals(certificate, credential.leafCertificate());
    }

    /**
     * Checks that a missing explicit alias fails even when a usable default entry exists.
     *
     * @throws Exception if the keystore cannot be loaded
     */
    @Test
    @DisplayName("fromKeyStore throws CredentialException for an unknown alias")
    void fromKeyStoreUnknownAlias() throws Exception {
        KeyStore keyStore = loadKeyStore();

        assertThrows(
                CredentialException.class,
                () -> SigningCredential.fromKeyStore(keyStore, PASSWORD, "does-not-exist")
        );
    }

    /** Checks the credential-specific failure reported for an absent store. */
    @Test
    @DisplayName("fromKeyStore throws CredentialException for a null KeyStore")
    void fromKeyStoreNullStore() {
        assertThrows(
                CredentialException.class,
                () -> SigningCredential.fromKeyStore(null, PASSWORD)
        );
    }

    /**
     * Isolates key recovery failure by supplying an incorrect password to an already loaded store.
     *
     * @throws Exception if the keystore cannot be loaded
     */
    @Test
    @DisplayName("fromKeyStore throws CredentialException for a wrong password")
    void fromKeyStoreWrongPassword() throws Exception {
        KeyStore keyStore = loadKeyStore();

        assertThrows(
                CredentialException.class,
                () -> SigningCredential.fromKeyStore(keyStore, "wrong".toCharArray())
        );
    }
}
