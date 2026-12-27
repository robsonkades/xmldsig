package io.github.robsonkades.xmldsig;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.Transform;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises the signing overloads and the integrity policy using a minimal NF-e.
 * Includes malformed inputs, changes after signing, stream ownership and output
 * equivalence when documents grow beyond the initial buffer estimate.
 */
class XmlSignerTest {

    /** Password for the disposable PKCS#12 test fixture. */
    private static final char[] PASSWORD = "changeit".toCharArray();
    /** NF-e namespace used for locating the signed element during customization. */
    private static final String NS = "http://www.portalfiscal.inf.br/nfe";
    /** Minimal input with a single direct child carrying the signing identifier. */
    private static final String SAMPLE =
            "<NFe xmlns=\"" + NS + "\">"
                    + "<infNFe Id=\"NFe35240112345678000190550010000000011000000017\">"
                    + "<ide><cUF>35</cUF></ide>"
                    + "</infNFe></NFe>";

    /** Signer shared by the round-trip and rejection cases. */
    private static XmlSigner signer;

    /**
     * Initializes the signer from the test keystore using default limits.
     *
     * @throws Exception if the PKCS#12 fixture or its signing material cannot be loaded
     */
    @BeforeAll
    static void createSigner() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = XmlSignerTest.class.getResourceAsStream("/test-keystore.p12")) {
            keyStore.load(in, PASSWORD);
        }
        signer = XmlSigner.of(SigningCredential.fromKeyStore(keyStore, PASSWORD));
    }

    /**
     * Encodes the sample for tests that supply bytes or streams.
     *
     * @return a fresh UTF-8 input array
     */
    private static byte[] sampleBytes() {
        return SAMPLE.getBytes(StandardCharsets.UTF_8);
    }

    /** Checks the presence of both the signature wrapper and its value in serialized output. */
    @Test
    @DisplayName("signed document embeds a Signature element")
    void signedDocumentHasSignature() {
        String signed = new String(signer.sign(sampleBytes()), StandardCharsets.UTF_8);

        assertTrue(signed.contains("Signature"), signed);
        assertTrue(signed.contains("SignatureValue"), signed);
    }

    /** Verifies the returned bytes directly to cover the array path end to end. */
    @Test
    @DisplayName("round-trip: a signed byte[] document passes integrity verification")
    void roundTripBytes() {
        byte[] signed = signer.sign(sampleBytes());

        VerificationResult result = XmlSigner.verifyIntegrity(signed);

        assertTrue(result.valid(), result.detail());
    }

    /** Checks the success diagnostic exposed by the string verification overload. */
    @Test
    @DisplayName("round-trip: the String overload signs and verifies with detail \"OK\"")
    void roundTripString() {
        String signed = signer.sign(SAMPLE);

        VerificationResult result = XmlSigner.verifyIntegrity(signed);

        assertTrue(result.valid());
        assertEquals("OK", result.detail());
    }

    /** Verifies the bytes collected from a caller-owned output stream. */
    @Test
    @DisplayName("round-trip: the stream overload signs and verifies")
    void roundTripStream() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        signer.sign(new ByteArrayInputStream(sampleBytes()), out);

        assertTrue(XmlSigner.verifyIntegrity(out.toByteArray()).valid());
    }

    /** Changes a field inside the referenced element and checks that its original signature fails. */
    @Test
    @DisplayName("verification fails when the signed content is tampered with")
    void tamperedContentFailsVerification() {
        String signed = signer.sign(SAMPLE);
        String tampered = signed.replace("<cUF>35</cUF>", "<cUF>36</cUF>");
        assertNotEquals(signed, tampered);

        VerificationResult result = XmlSigner.verifyIntegrity(tampered);

        assertFalse(result.valid());
    }

    /** Introduces a second target at the root level and checks the duplicate identifier diagnostic. */
    @Test
    @DisplayName("verifyIntegrity rejects a document with duplicate Ids (signature wrapping)")
    void duplicateIdFailsVerification() {
        String signed = signer.sign(SAMPLE);
        String wrapped = signed.replace(
                "</NFe>",
                "<Wrapper Id=\"NFe35240112345678000190550010000000011000000017\"/></NFe>"
        );

        VerificationResult result = XmlSigner.verifyIntegrity(wrapped);

        assertFalse(result.valid());
        assertTrue(result.detail().contains("Multiple elements with Id"), result.detail());
    }

    /** Checks that the new attribute is present in the output and covered by a valid signature. */
    @Test
    @DisplayName("customizer mutates the signed element before signing and still verifies")
    void customizerAppliedBeforeSigning() {
        DocumentCustomizer addAttribute = document -> {
            Element infNFe = (Element) document.getElementsByTagNameNS(NS, "infNFe").item(0);
            infNFe.setAttribute("versao", "4.00");
        };

        byte[] signed = signer.sign(sampleBytes(), addAttribute);
        String asString = new String(signed, StandardCharsets.UTF_8);

        assertTrue(asString.contains("versao=\"4.00\""), asString);
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }

    /** Checks the signing failure for well-formed XML with no selectable target. */
    @Test
    @DisplayName("signing throws when no element carries an Id attribute")
    void signingWithoutIdThrows() {
        byte[] noId = "<root><child>x</child></root>".getBytes(StandardCharsets.UTF_8);

        assertThrows(XmlSignatureException.class, () -> signer.sign(noId));
    }

    /** Checks the exception type for a missing byte array passed to signing. */
    @Test
    @DisplayName("signing rejects null input")
    void signingRejectsNull() {
        assertThrows(XmlSignatureException.class, () -> signer.sign((byte[]) null));
    }

    /** Checks the signing failure for a zero-length byte array. */
    @Test
    @DisplayName("signing rejects empty input")
    void signingRejectsEmpty() {
        assertThrows(XmlSignatureException.class, () -> signer.sign(new byte[0]));
    }

    /** Checks that signer construction requires a credential immediately. */
    @Test
    @DisplayName("of rejects a null credential")
    void ofRejectsNull() {
        assertThrows(NullPointerException.class, () -> XmlSigner.of(null));
    }

    /** Checks that a missing signature produces a diagnostic on an otherwise parseable document. */
    @Test
    @DisplayName("verifyIntegrity reports an unsigned document as invalid")
    void unsignedDocumentIsInvalid() {
        VerificationResult result = XmlSigner.verifyIntegrity(SAMPLE);

        assertFalse(result.valid());
        assertEquals("No Signature element found", result.detail());
    }

    /** Checks the exception type for a missing byte array passed to verification. */
    @Test
    @DisplayName("verifyIntegrity rejects null input")
    void verifyRejectsNull() {
        assertThrows(XmlSignatureException.class, () -> XmlSigner.verifyIntegrity((byte[]) null));
    }

    /**
     * Verifies that processing instructions survive output and that changing their data invalidates the signature.
     */
    @Test
    void processingInstructionsInsideTheReferenceSurviveSerialization() {
        String xml = SAMPLE.replace("<ide>", "<?fiscal ação 𝄞?><?empty?><ide>");
        String signed = signer.sign(xml);
        assertTrue(signed.contains("<?fiscal ação 𝄞?><?empty?>"));
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
        assertFalse(XmlSigner.verifyIntegrity(signed.replace("ação", "other")).valid());
    }

    /** Observes stream closure on successful and failed parses and the output flush on success. */
    @Test
    void streamsBelongToCallerEvenWhenTheParserFails() {
        class Source extends ByteArrayInputStream {
            boolean closed;

            Source(String xml) {
                super(xml.getBytes(StandardCharsets.UTF_8));
            }

            @Override
            public void close() {
                closed = true;
            }
        }
        class Destination extends ByteArrayOutputStream {
            boolean closed;
            boolean flushed;

            @Override
            public void close() {
                closed = true;
            }

            @Override
            public void flush() {
                flushed = true;
            }
        }
        Source valid = new Source(SAMPLE);
        Destination output = new Destination();
        signer.sign(valid, output);
        assertFalse(valid.closed);
        assertFalse(output.closed);
        assertTrue(output.flushed);
        Source broken = new Source("<NFe><infNFe>");
        assertThrows(XmlSignatureException.class, () -> signer.sign(broken, output));
        assertFalse(broken.closed);
        assertFalse(output.closed);
    }

    /** Checks I/O cause propagation, DTD rejection and recovery on the next well-formed input. */
    @Test
    void parsingRecoversAfterIoFailureAndRejectsDtd() {
        InputStream failure = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("read failed");
            }
        };
        XmlSignatureException error = assertThrows(
                XmlSignatureException.class,
                () -> signer.sign(failure, new ByteArrayOutputStream())
        );
        assertEquals("read failed", error.getCause().getMessage());
        assertThrows(XmlSignatureException.class, () -> signer.sign("<!DOCTYPE NFe>" + SAMPLE));
        assertTrue(XmlSigner.verifyIntegrity(signer.sign(SAMPLE)).valid());
    }

    /** Uses an undecodable certificate to establish that structural checks run before certificate decoding. */
    @Test
    void rejectsUnsupportedProfilesBeforeDecodingTheCertificate() {
        String signed = signer.sign(SAMPLE);
        String broken = signed.replaceFirst("<X509Certificate>[^<]+", "<X509Certificate>broken");
        assertNotEquals(signed, broken);
        String duplicate = broken.replace("</SignedInfo>", "<Reference URI=\"#extra\"/></SignedInfo>");
        assertTrue(XmlSigner.verifyIntegrity(duplicate).detail().contains("exactly one Reference"));
        String enveloped = "<Transform Algorithm=\"" + Transform.ENVELOPED + "\"/>";
        String c14n = "<Transform Algorithm=\"" + CanonicalizationMethod.INCLUSIVE + "\"/>";
        assertTrue(broken.contains(enveloped + c14n));
        String duplicateC14n = broken.replace(enveloped, c14n);
        assertTrue(XmlSigner.verifyIntegrity(duplicateC14n).detail().contains("transform sequence"));
        String reversed = broken.replace(enveloped + c14n, c14n + enveloped);
        assertTrue(XmlSigner.verifyIntegrity(reversed).detail().contains("transform sequence"));
        String extra = broken.replace("</Transforms>", c14n + "</Transforms>");
        assertTrue(XmlSigner.verifyIntegrity(extra).detail().contains("transform sequence"));
        String external = broken.replaceFirst("URI=\"#[^\"]+\"", "URI=\"urn:other\"");
        assertTrue(XmlSigner.verifyIntegrity(external).detail().contains("same-document"));
        String multiple = broken.replace(
                "</X509Data>",
                "<X509Certificate>broken</X509Certificate>".repeat(8) + "</X509Data>"
        );
        assertTrue(XmlSigner.verifyIntegrity(multiple).detail().contains("profile limits"));
        String oversized = broken.replace(">broken<", ">" + "a".repeat(132_000) + "<");
        assertTrue(XmlSigner.verifyIntegrity(oversized).detail().contains("profile limits"));
        String tooManyNodes = broken.replace("</Signature>", "<Object/>".repeat(256) + "</Signature>");
        assertTrue(XmlSigner.verifyIntegrity(tooManyNodes).detail().contains("profile limits"));
    }

    /** Checks that the verifier searches the full document for extra signatures and duplicate identifiers. */
    @Test
    void rejectsAnExtraSignatureAndNestedDuplicateIds() {
        String signed = signer.sign(SAMPLE);
        String duplicate = signed.replace(
                "</NFe>",
                "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/></NFe>"
        );
        assertTrue(XmlSigner.verifyIntegrity(duplicate).detail().contains("Multiple Signature"));
        String nested = signed.replace("</NFe>", "<other>" + SAMPLE + "</other></NFe>");
        assertTrue(XmlSigner.verifyIntegrity(nested).detail().contains("Multiple elements with Id"));
    }

    /** Compares all three output forms on escaped text containing supplementary Unicode characters. */
    @Test
    void arrayAndStreamOutputsMatchForLargeEscapedMultibyteDocuments() {
        String xml = SAMPLE.replace(">35<", ">" + "ação𝄞&amp;&lt;>".repeat(12_000) + "<");
        byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
        byte[] signed = signer.sign(bytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        signer.sign(new ByteArrayInputStream(bytes), out);
        assertArrayEquals(signed, out.toByteArray());
        assertArrayEquals(signed, signer.sign(xml).getBytes(StandardCharsets.UTF_8));
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }

    /** Checks the exact-size allocation path with a document exceeding the shared scratch capacity. */
    @Test
    void arrayAboveScratchCapacityMatchesStreamOutput() {
        byte[] input = SAMPLE.replace(">35<", ">" + "a".repeat(2 * 1024 * 1024) + "<")
                .getBytes(StandardCharsets.UTF_8);
        byte[] signed = signer.sign(input);
        var out = new ByteArrayOutputStream();
        signer.sign(new ByteArrayInputStream(input), out);
        assertArrayEquals(signed, out.toByteArray());
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }

    /** Expands a small input during customization and compares the complete output across overloads. */
    @Test
    void largeCustomizationExceedsTheSmallDocumentEstimateWithoutTruncation() {
        String text = ("x".repeat(8190) + "&<>\r𝄞").repeat(15);
        DocumentCustomizer expand = doc -> doc.getElementsByTagName("cUF").item(0).setTextContent(text);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        signer.sign(new ByteArrayInputStream(sampleBytes()), out, expand);
        byte[] signed = signer.sign(sampleBytes(), expand);
        assertArrayEquals(signed, out.toByteArray());
        assertEquals(out.toString(StandardCharsets.UTF_8), signer.sign(SAMPLE, expand));
        assertTrue(XmlSigner.verifyIntegrity(signed).valid());
    }
}
