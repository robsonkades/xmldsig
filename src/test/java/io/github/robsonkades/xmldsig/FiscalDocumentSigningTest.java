package io.github.robsonkades.xmldsig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks signing and verification of six small fiscal XML fixtures. Each places
 * the element carrying {@code Id} directly under the document root, next to the
 * generated signature. These tests cover placement and integrity. They do not
 * validate complete fiscal schemas or submit documents to an authority.
 */
class FiscalDocumentSigningTest {

    /** Password for the disposable PKCS#12 test fixture. */
    private static final char[] PASSWORD = "changeit".toCharArray();

    /** Signer reused across fiscal layouts to exercise target discovery by attribute. */
    private static XmlSigner signer;

    /**
     * Creates the signer shared by all fiscal fixtures.
     *
     * @throws Exception if the PKCS#12 fixture or its signing material cannot be loaded
     */
    @BeforeAll
    static void createSigner() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = FiscalDocumentSigningTest.class.getResourceAsStream("/test-keystore.p12")) {
            keyStore.load(in, PASSWORD);
        }
        signer = XmlSigner.of(SigningCredential.fromKeyStore(keyStore, PASSWORD));
    }

    /**
     * Reads a fiscal sample without character conversion.
     *
     * @param path absolute resource path under the test classpath
     * @return the complete XML fixture
     * @throws IOException if reading the fixture fails
     */
    private static byte[] resource(String path) throws IOException {
        try (InputStream in = FiscalDocumentSigningTest.class.getResourceAsStream(path)) {
            assertNotNull(in, "missing test resource: " + path);
            return in.readAllBytes();
        }
    }

    /**
     * Minifies and signs each layout, then verifies the resulting document after serialization.
     *
     * @param label fiscal model displayed for a failing case
     * @param path  classpath location of the corresponding XML
     * @throws IOException if the fiscal sample cannot be read
     */
    @ParameterizedTest(name = "{0}")
    @DisplayName("signs and verifies each fiscal document type")
    @CsvSource({
            "NF-e model 55, /fiscal/nfe.xml",
            "NFC-e model 65, /fiscal/nfce.xml",
            "CT-e, /fiscal/cte.xml",
            "MDF-e, /fiscal/mdfe.xml",
            "NFS-e national, /fiscal/nfse.xml",
            "NF-e event, /fiscal/evento-nfe.xml"
    })
    void signsAndVerifies(String label, String path) throws IOException {
        byte[] signed = signer.sign(
                resource(path), document -> {
                    XmlMinify.minify().customize(document);
                }
        );

        assertTrue(new String(signed, StandardCharsets.UTF_8).contains("Signature"), label);

        VerificationResult result = XmlSigner.verifyIntegrity(signed);
        assertTrue(result.valid(), () -> label + ": " + result.detail());
    }

    /**
     * Checks reference resolution for an NF-e event identifier without minifying the event.
     *
     * @throws IOException if the event sample cannot be read
     */
    @Test
    @DisplayName("signs an event whose Id uses the \"ID\" prefix instead of the access key")
    void signsEventWithIdPrefix() throws IOException {
        byte[] signed = signer.sign(resource("/fiscal/evento-nfe.xml"));

        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }

    /**
     * Checks both the QR code's CDATA representation and the integrity of the signed NFC-e.
     *
     * @throws IOException if the NFC-e sample cannot be read
     */
    @Test
    @DisplayName("preserves the NFC-e qrCode CDATA section through the signing pipeline")
    void preservesNfceQrCodeCdata() throws IOException {
        byte[] signed = signer.sign(resource("/fiscal/nfce.xml"));
        String asString = new String(signed, StandardCharsets.UTF_8);

        assertTrue(asString.contains("<![CDATA[https://"), asString);
        assertTrue(asString.contains("</qrCode>"), asString);
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }
}
