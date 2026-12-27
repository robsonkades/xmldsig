package io.github.robsonkades.xmldsig;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.util.Base64;
import java.util.List;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Element;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks certificate encoding and compatibility with signatures produced by the
 * JDK XMLDSig provider independently of {@link XmlSigner}.
 */
class XmlInteropTest {
    /** Shared key and certificate used by both XML signature providers. */
    private static SigningCredential credential;

    /**
     * Loads the disposable PKCS#12 key and its X.509 certificate chain once for the suite.
     *
     * @throws Exception if the fixture or its signing material cannot be loaded
     */
    @BeforeAll
    static void loadCredential() throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        char[] password = "changeit".toCharArray();
        try (var stream = XmlInteropTest.class.getResourceAsStream("/test-keystore.p12")) {
            store.load(stream, password);
        }
        credential = SigningCredential.fromKeyStore(store, password);
    }

    /**
     * Decodes the sole embedded certificate with the basic Base64 decoder and compares
     * the result to the leaf certificate's encoded bytes.
     *
     * @throws Exception if the document cannot be parsed or the certificate cannot be encoded
     */
    @Test
    void emitsOneUnbrokenCertificateWithTheExpectedDerEncoding() throws Exception {
        byte[] signed = XmlSigner.of(credential).sign("<root><item Id=\"A\"/></root>".getBytes(UTF_8));
        var doc = DocumentBuilderFactory.newDefaultNSInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(signed));
        var certificates = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "X509Certificate");
        assertEquals(1, certificates.getLength());
        assertArrayEquals(
                credential.leafCertificate().getEncoded(),
                Base64.getDecoder().decode(certificates.item(0).getTextContent())
        );
    }

    /**
     * Signs a namespaced document with RSA-SHA256 using the JDK provider.
     * Checks the original signature and a subsequent change to the referenced text.
     *
     * @param enveloped whether to prepend the enveloped transform to inclusive canonicalization
     * @throws Exception if the independent signature cannot be created or serialized
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void acceptsIndependentJdkSignaturesWithOptionalEnvelopedTransform(boolean enveloped) throws Exception {
        String xml = "<doc xmlns=\"urn:test\"><item Id=\"A\"><?note kept?>ação</item></doc>";
        var doc = DocumentBuilderFactory.newDefaultNSInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(UTF_8)));
        var root = doc.getDocumentElement();
        ((Element) root.getFirstChild()).setIdAttribute("Id", true);
        var factory = XMLSignatureFactory.getInstance("DOM", "XMLDSig");
        var transforms = new java.util.ArrayList<Transform>();
        if (enveloped) {
            transforms.add(factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null));
        }
        transforms.add(factory.newTransform(CanonicalizationMethod.INCLUSIVE, (TransformParameterSpec) null));
        var reference = factory.newReference(
                "#A", factory.newDigestMethod(DigestMethod.SHA256, null),
                transforms, null, null
        );
        var info = factory.newSignedInfo(
                factory.newCanonicalizationMethod(
                        CanonicalizationMethod.INCLUSIVE,
                        (C14NMethodParameterSpec) null
                ), factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null),
                List.of(reference)
        );
        var keys = factory.getKeyInfoFactory();
        var keyInfo = keys.newKeyInfo(List.of(keys.newX509Data(List.of(credential.leafCertificate()))));
        var context = new DOMSignContext(credential.privateKey(), root);
        context.setDefaultNamespacePrefix("ds");
        factory.newXMLSignature(info, keyInfo).sign(context);
        var out = new ByteArrayOutputStream();
        DomSerializer.write(doc, out);
        var result = XmlSigner.verifyIntegrity(out.toByteArray());
        assertTrue(result.valid(), result.detail());
        assertFalse(XmlSigner.verifyIntegrity(out.toString(UTF_8).replace("ação", "changed")).valid());
    }
}
