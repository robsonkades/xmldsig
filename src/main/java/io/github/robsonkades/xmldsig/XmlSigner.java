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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import javax.xml.crypto.AlgorithmMethod;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.KeySelectorException;
import javax.xml.crypto.KeySelectorResult;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.XMLCryptoContext;
import javax.xml.crypto.XMLStructure;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;

import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.apache.xml.security.Init;
import org.apache.xml.security.utils.XMLUtils;
import org.jspecify.annotations.Nullable;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Signs Brazilian fiscal XML documents and verifies embedded XML signatures.
 * Create one signer per certificate and share it across threads. The signer retains
 * the private key and pre-encoded leaf certificate. Each operation uses its own DOM,
 * signature factory and cryptographic context.
 *
 * <pre>{@code
 * SigningCredential credential = SigningCredential.fromKeyStore(keyStore, keyPassword);
 * XmlSigner signer = XmlSigner.of(credential);
 * byte[] signed = signer.sign(xmlBytes);
 * VerificationResult result = XmlSigner.verifyIntegrity(signed);
 * }</pre>
 *
 * <h2>Signing target and output</h2>
 * <p>After optional {@linkplain DocumentCustomizer customization}, the signer selects
 * the first element in document order with an {@code Id} attribute. A blank value
 * causes signing to fail even if a later element has a usable identifier.
 * The signer appends a {@code Signature} to the document root and embeds only the
 * leaf certificate in {@code KeyInfo}.
 *
 * <p>For a verifiable round trip, give the target a unique {@code Id} and place it
 * directly under the root. This matches NF-e, NFC-e, CT-e, MDF-e, NF-e events and
 * national NFS-e. A deeper target can be signed, but {@link #verifyIntegrity(byte[])}
 * rejects it because the target and signature have different parents.
 *
 * <p>For compatibility with the SEFAZ fiscal profile, signing uses RSA-SHA1, a SHA-1
 * digest, the enveloped signature transform and inclusive canonicalization without
 * comments. The signing algorithms are fixed. SHA-1 is a legacy algorithm, so check
 * that the receiving system requires this profile.
 *
 * <p>Output is UTF-8 without an XML declaration. The parser rejects DTDs and skips
 * comments. Serialization preserves CDATA sections and processing instructions
 * inside the root and omits comments.
 *
 * <h2>Integrity and trust</h2>
 * <p>Verification checks the reference and signature against the embedded certificate.
 * It leaves certificate trust, signer identity and the interpretation of unsigned
 * data to the caller. See {@link #verifyIntegrity(byte[])} for the accepted profile.
 *
 * <h2>Resource limits and initialization</h2>
 * <p>Use {@link XmlLimits} to limit input size and share a concurrency limit.
 * The stream overloads still build a DOM but write the signed document in chunks.
 * The string signing overloads convert the input to UTF-8 and decode the signed bytes.
 * A string passed to signing or verification should omit the XML encoding declaration
 * or declare UTF-8. Supply the original bytes for documents declaring another encoding.
 *
 * <p>Apache Santuario reads {@code org.apache.xml.security.ignoreLineBreaks} at
 * initialization. This class sets the property to {@code true} if absent and fails
 * initialization if Santuario still inserts line breaks. If another component loads
 * Santuario first, start the JVM with {@code -Dorg.apache.xml.security.ignoreLineBreaks=true}.
 *
 * @since 1.0
 */
public final class XmlSigner {

    /** Case-sensitive attribute registered on the target for same-document references. */
    private static final String ID_ATTRIBUTE = "Id";
    /** Minimum RSA modulus length accepted by the embedded certificate selector. */
    private static final int MIN_RSA_KEY_BITS = 1024;
    /** Santuario validation context property used when reading an embedded signature. */
    private static final String SECURE_VALIDATION = "org.apache.jcp.xml.dsig.secureValidation";

    /** System property controlling line wrapping in Santuario Base64 output. */
    private static final String ORG_APACHE_XML_SECURITY_IGNORE_LINE_BREAKS = "org.apache.xml.security.ignoreLineBreaks";

    static {
        // Must run before any Santuario class initializes: the flag is read exactly once.
        if (System.getProperty(ORG_APACHE_XML_SECURITY_IGNORE_LINE_BREAKS) == null) {
            System.setProperty(ORG_APACHE_XML_SECURITY_IGNORE_LINE_BREAKS, "true");
        }
        if (!Init.isInitialized()) {
            Init.init();
        }
        if (!XMLUtils.ignoreLineBreaks()) {
            throw new IllegalStateException("""
                    Apache Santuario was initialized before ignoreLineBreaks was set; signatures \
                    would contain line breaks and be rejected by SEFAZ. \
                    Add -Dorg.apache.xml.security.ignoreLineBreaks=true to the JVM arguments.""");
        }
    }

    // Share provider registrations only. JSR 105 factories and the XML structures
    // they create belong to a single operation.
    /** Provider used to obtain a fresh DOM signature factory for each operation. */
    private static final Provider PROVIDER = new XMLDSigRI();

    /** Stateless key selector shared by validation contexts. */
    private static final KeySelector EMBEDDED_CERTIFICATE_KEY_SELECTOR = new EmbeddedCertificateKeySelector();

    /** Key used for all signatures produced by this instance. */
    private final PrivateKey privateKey;
    /** Base64 representation of the leaf certificate for insertion into each document. */
    private final String certificateBase64;
    /** Size and concurrency limits shared by signing operations. */
    private final XmlLimits limits;

    /**
     * Retains the key and encodes the leaf certificate once for reuse.
     *
     * @param credential source of the key and the certificate
     * @param limits     policy to apply to each signing operation
     * @throws NullPointerException if {@code limits} is {@code null}
     * @throws CredentialException if the leaf certificate cannot be encoded
     */
    private XmlSigner(SigningCredential credential, XmlLimits limits) {
        this.limits = Objects.requireNonNull(limits, "limits must not be null");
        this.privateKey = credential.privateKey();
        try {
            this.certificateBase64 = Base64.getEncoder().encodeToString(credential.leafCertificate().getEncoded());
        } catch (CertificateEncodingException e) {
            throw new CredentialException("Cannot encode signing certificate", e);
        }
    }

    /**
     * Creates a reusable signer with {@link XmlLimits#DEFAULT}.
     *
     * @param credential signing key and certificate chain
     * @return a thread-safe signer bound to the supplied credential
     * @throws NullPointerException if {@code credential} is {@code null}
     * @throws CredentialException if the leaf certificate cannot be encoded
     */
    public static XmlSigner of(SigningCredential credential) {
        return of(credential, XmlLimits.DEFAULT);
    }

    /**
     * Creates a signer that uses the supplied limits for all signing operations.
     * Pass the same limits to {@link #verifyIntegrity(byte[], XmlLimits)} to share
     * the concurrency limit with verification.
     *
     * @param credential signing key and certificate chain
     * @param limits     input size and concurrency policy
     * @return a thread-safe signer sharing the supplied limits
     * @throws NullPointerException if either argument is {@code null}
     * @throws CredentialException if the leaf certificate cannot be encoded
     */
    public static XmlSigner of(SigningCredential credential, XmlLimits limits) {
        return new XmlSigner(Objects.requireNonNull(credential, "credential must not be null"), limits);
    }

    /**
     * Signs the first element with an {@code Id} attribute in document order.
     *
     * @param xml XML document as bytes
     * @return a new UTF-8 array containing the signed document
     * @throws XmlSignatureException if the input is {@code null}, empty, oversized or malformed,
     *         the target is missing or has a blank {@code Id}, or signing fails
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public byte[] sign(byte[] xml) {
        return doSign(xml, null);
    }

    /**
     * Customizes the parsed DOM before selecting the element to sign.
     * Only the original input counts toward the byte limit. An exception from
     * the customizer propagates unchanged.
     *
     * @param xml        XML document as bytes
     * @param customizer changes to apply to the parsed document
     * @return a new UTF-8 array containing the customized and signed document
     * @throws NullPointerException if {@code customizer} is {@code null}
     * @throws XmlSignatureException if the input is {@code null}, empty, oversized or malformed,
     *         the customized document lacks a usable target or signing fails
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public byte[] sign(byte[] xml, DocumentCustomizer customizer) {
        Objects.requireNonNull(customizer, "customizer must not be null");
        return doSign(xml, customizer);
    }

    /**
     * Encodes the XML as UTF-8, signs it and returns the signed text.
     * Use {@link #sign(byte[])} when the document is already encoded.
     *
     * @param xml XML text whose UTF-8 encoding fits the configured input limit
     * @return the signed document without an XML declaration
     * @throws XmlSignatureException if the input is {@code null}, blank, oversized or malformed,
     *         the target is missing or has a blank {@code Id}, or signing fails
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public String sign(String xml) {
        return signToString(xml, null);
    }

    /**
     * Encodes the XML as UTF-8 and customizes the parsed document before signing.
     * An exception from the customizer propagates unchanged.
     *
     * @param xml        XML text whose UTF-8 encoding fits the configured input limit
     * @param customizer changes to apply before selecting the signing target
     * @return the customized and signed document without an XML declaration
     * @throws NullPointerException if {@code customizer} is {@code null}
     * @throws XmlSignatureException if the input is {@code null}, blank, oversized or malformed,
     *         the customized document lacks a usable target or signing fails
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public String sign(String xml, DocumentCustomizer customizer) {
        Objects.requireNonNull(customizer, "customizer must not be null");
        return signToString(xml, customizer);
    }

    /**
     * Parses the input into a DOM, signs it and writes the result in UTF-8 chunks.
     * Both streams remain open. The output is flushed on success and may contain
     * a partial document if a write fails.
     *
     * @param input  XML source, subject to the configured byte limit
     * @param output destination for the signed document
     * @throws NullPointerException if either stream is {@code null}
     * @throws XmlSignatureException if the input exceeds the limit, parsing fails,
     *         the target is unusable, signing fails or an I/O error occurs
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public void sign(InputStream input, OutputStream output) {
        doSign(input, output, null);
    }

    /**
     * Customizes the parsed DOM, signs it and writes the result in UTF-8 chunks.
     * The signer leaves both streams open and holds any concurrency slot through
     * the final flush. An exception from the customizer propagates unchanged.
     *
     * @param input      XML source, subject to the configured byte limit
     * @param output     destination for the signed document, flushed on success
     * @param customizer changes to apply before selecting the signing target
     * @throws NullPointerException if any argument is {@code null}
     * @throws XmlSignatureException if the input exceeds the limit, parsing fails,
     *         the customized target is unusable, signing fails or an I/O error occurs
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public void sign(InputStream input, OutputStream output, DocumentCustomizer customizer) {
        Objects.requireNonNull(customizer, "customizer must not be null");
        doSign(input, output, customizer);
    }

    /**
     * Keeps input encoding and output decoding within the signing operation's slot.
     *
     * @param xml        original document text
     * @param customizer optional change to the parsed DOM
     * @return signed XML decoded from the serializer's UTF-8 buffer
     * @throws XmlSignatureException if input processing, signing or serialization fails
     * @throws java.util.concurrent.RejectedExecutionException if no slot is available
     */
    private String signToString(String xml, @Nullable DocumentCustomizer customizer) {
        limits.enter();
        try {
            byte[] bytes = limits.encode(xml);
            Document document = XmlParser.parse(bytes, limits);
            customizeAndSign(document, customizer);
            return DomSerializer.writeToString(document, bytes.length, certificateBase64.length());
        } catch (IOException e) {
            throw new XmlSignatureException("XML signing failed", e);
        } finally {
            limits.exit();
        }
    }

    /**
     * Signs a byte array and uses the input length to estimate the result size.
     *
     * @param xml        original XML bytes
     * @param customizer optional change to the parsed DOM
     * @return an independent array containing the signed XML
     * @throws XmlSignatureException if input processing, signing or serialization fails
     * @throws java.util.concurrent.RejectedExecutionException if no slot is available
     */
    private byte[] doSign(byte[] xml, @Nullable DocumentCustomizer customizer) {
        limits.enter();
        try {
            Document document = XmlParser.parse(xml, limits);
            customizeAndSign(document, customizer);
            return DomSerializer.writeToBytes(document, xml.length, certificateBase64.length());
        } catch (IOException e) {
            throw new XmlSignatureException("XML signing failed", e);
        } finally {
            limits.exit();
        }
    }

    /**
     * Holds a shared slot from the first input read through the final output flush.
     *
     * @param input      caller-owned XML source
     * @param output     caller-owned UTF-8 destination
     * @param customizer optional change to the parsed DOM
     * @throws XmlSignatureException if input processing, signing or output fails
     * @throws java.util.concurrent.RejectedExecutionException if no slot is available
     */
    private void doSign(InputStream input, OutputStream output, @Nullable DocumentCustomizer customizer) {
        Objects.requireNonNull(output, "output must not be null");
        limits.enter();
        try {
            Document document = XmlParser.parse(input, limits);
            customizeAndSign(document, customizer);
            DomSerializer.write(document, output);
        } catch (IOException e) {
            throw new XmlSignatureException("XML signing failed", e);
        } finally {
            limits.exit();
        }
    }

    /**
     * Runs the optional callback before target selection and wraps checked provider failures.
     *
     * @param document   parsed document to sign in place
     * @param customizer changes to apply, or {@code null} to sign the parsed DOM as supplied
     * @throws XmlSignatureException if the target is unusable or the provider cannot sign
     */
    private void customizeAndSign(Document document, @Nullable DocumentCustomizer customizer) {
        if (customizer != null) {
            customizer.customize(document);
        }
        try {
            signInPlace(document);
        } catch (GeneralSecurityException | MarshalException | XMLSignatureException e) {
            throw new XmlSignatureException("XML signing failed", e);
        }
    }

    /**
     * Registers the target's {@code Id}, builds a single local reference and appends the
     * signature and leaf certificate to the root.
     *
     * @param document DOM after customization
     * @throws XmlSignatureException if no target exists or its {@code Id} is blank
     * @throws GeneralSecurityException if the provider cannot create the requested algorithms
     * @throws MarshalException if the provider cannot write the signature structure
     * @throws XMLSignatureException if signature generation fails
     */
    private void signInPlace(Document document) throws GeneralSecurityException, MarshalException, XMLSignatureException {
        Element target = findElementWithId(document);
        String id = target.getAttribute(ID_ATTRIBUTE);
        if (id.isBlank()) {
            throw new XmlSignatureException("Signable element has a blank Id attribute");
        }
        target.setIdAttribute(ID_ATTRIBUTE, true);

        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM", PROVIDER);
        Reference reference = factory.newReference(
                "#" + id,
                factory.newDigestMethod(DigestMethod.SHA1, null),
                List.of(
                        factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                        factory.newTransform(
                                CanonicalizationMethod.INCLUSIVE,
                                (TransformParameterSpec) null
                        )
                ),
                null,
                null
        );

        SignedInfo signedInfo = factory.newSignedInfo(
                factory.newCanonicalizationMethod(
                        CanonicalizationMethod.INCLUSIVE,
                        (C14NMethodParameterSpec) null
                ),
                factory.newSignatureMethod(SignatureMethod.RSA_SHA1, null),
                List.of(reference)
        );

        Element data = document.createElementNS(XMLSignature.XMLNS, "X509Data");
        Element leaf = document.createElementNS(XMLSignature.XMLNS, "X509Certificate");
        leaf.appendChild(document.createTextNode(certificateBase64));
        data.appendChild(leaf);
        KeyInfo keyInfo = factory.getKeyInfoFactory().newKeyInfo(List.of(new DOMStructure(data)));
        XMLSignature signature = factory.newXMLSignature(signedInfo, keyInfo);
        signature.sign(new DOMSignContext(privateKey, document.getDocumentElement()));
    }

    // ------------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------------

    /**
     * Checks the integrity of one embedded XML signature using {@link XmlLimits#DEFAULT}.
     * The signature must reference exactly one element by a local {@code #Id}. That
     * identifier must be unique in the document and the target must be a sibling of
     * the signature. The check compares their parents. It does not require that parent
     * to be the document root or check the fiscal name of the target.
     *
     * <p>The profile allows RSA-SHA1 or RSA-SHA256 signatures, SHA-1 or SHA-256 digests
     * and inclusive canonicalization with or without comments. A reference can use an
     * optional enveloped transform followed by optional inclusive canonicalization.
     * The parser discards XML comments before verification.
     *
     * <p>Before decoding certificates, verification limits the signature subtree to
     * 256 nodes, 131,072 UTF-16 code units of node and attribute values and eight X.509
     * certificates. The first embedded X.509 certificate supplies the verification key.
     * The key selector rejects RSA moduli shorter than {@value #MIN_RSA_KEY_BITS} bits.
     *
     * <p><strong>Certificate trust is outside this check.</strong> A different signer can
     * supply a different certificate and sign the document again. Validate the signer's
     * identity and certificate chain separately.
     *
     * @param xml signed XML bytes, including the signature
     * @return success, or an invalid result explaining a missing signature, policy
     *         violation, digest mismatch or signature mismatch
     * @throws XmlSignatureException if the input is {@code null}, empty, oversized or malformed,
     *         or the provider cannot read or validate the signature
     */
    public static VerificationResult verifyIntegrity(byte[] xml) {
        return verifyIntegrity(xml, XmlLimits.DEFAULT);
    }

    /**
     * Performs the {@linkplain #verifyIntegrity(byte[]) integrity check} under explicit
     * limits. The input ceiling includes the entire signature and certificate data.
     *
     * @param xml    signed XML bytes
     * @param limits input size and concurrency policy, optionally shared with a signer
     * @return the integrity result with a diagnostic when invalid
     * @throws NullPointerException if {@code limits} is {@code null}
     * @throws XmlSignatureException if the input is {@code null}, empty, oversized or malformed,
     *         or the provider cannot read or validate the signature
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public static VerificationResult verifyIntegrity(byte[] xml, XmlLimits limits) {
        limits.enter();
        try {
            return verifyIntegrity(XmlParser.parse(xml, limits));
        } finally {
            limits.exit();
        }
    }

    /**
     * Checks the {@linkplain #verifyIntegrity(byte[]) integrity} of a signed XML string.
     * The UTF-8 encoding of the entire document must fit {@link XmlLimits#DEFAULT}.
     *
     * @param xml signed XML text
     * @return the integrity result with a diagnostic when invalid
     * @throws XmlSignatureException if the input is {@code null}, blank, oversized or malformed,
     *         or the provider cannot read or validate the signature
     */
    public static VerificationResult verifyIntegrity(String xml) {
        return verifyIntegrity(xml, XmlLimits.DEFAULT);
    }

    /**
     * Checks the {@linkplain #verifyIntegrity(byte[]) integrity} of a signed XML string
     * under explicit limits. The concurrency limit also covers UTF-8 encoding.
     *
     * @param xml    signed XML text
     * @param limits policy applied to the entire UTF-8 input, including the signature
     * @return the integrity result with a diagnostic when invalid
     * @throws NullPointerException if {@code limits} is {@code null}
     * @throws XmlSignatureException if the input is {@code null}, blank, oversized or malformed,
     *         or the provider cannot read or validate the signature
     * @throws java.util.concurrent.RejectedExecutionException if all shared slots are occupied
     */
    public static VerificationResult verifyIntegrity(String xml, XmlLimits limits) {
        limits.enter();
        try {
            return verifyIntegrity(XmlParser.parse(limits.encode(xml), limits));
        } finally {
            limits.exit();
        }
    }

    /**
     * Checks the DOM profile before unmarshalling and the provider model before validation.
     *
     * @param document parsed signed document
     * @return success or a diagnostic for a policy rejection or cryptographic mismatch
     * @throws XmlSignatureException if the provider cannot unmarshal or validate the signature
     */
    private static VerificationResult verifyIntegrity(Document document) {
        NodeList signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        Element signatureElement = (Element) signatures.item(0);
        if (signatureElement == null) {
            return VerificationResult.invalid("No Signature element found");
        }
        if (signatures.item(1) != null) {
            return VerificationResult.invalid("Multiple Signature elements found (possible signature wrapping)");
        }
        String problem = SignaturePolicy.preflight(signatureElement);
        if (problem != null) {
            return VerificationResult.invalid(problem);
        }

        DOMValidateContext context = new DOMValidateContext(EMBEDDED_CERTIFICATE_KEY_SELECTOR, signatureElement);
        context.setProperty(SECURE_VALIDATION, Boolean.TRUE);
        try {
            XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM", PROVIDER);
            XMLSignature signature = factory.unmarshalXMLSignature(context);
            String rejection = checkSignaturePolicy(signature, signatureElement, document);
            if (rejection != null) {
                return VerificationResult.invalid(rejection);
            }
            return signature.validate(context)
                    ? VerificationResult.ok()
                    : VerificationResult.invalid("Digest or signature value mismatch");
        } catch (MarshalException | XMLSignatureException e) {
            throw new XmlSignatureException("Unable to validate XML signature", e);
        }
    }

    /**
     * Checks the unmarshalled algorithms, transform order and reference target.
     * On success, registers the unique sibling's {@code Id} for provider dereferencing.
     *
     * @param signature        provider representation of the signature
     * @param signatureElement corresponding DOM element used to check sibling placement
     * @param document         entire document to search for matching identifiers
     * @return the rejection reason, or {@code null} when validation may proceed
     */
    private static @Nullable String checkSignaturePolicy(
            XMLSignature signature,
            Element signatureElement,
            Document document
    ) {
        SignedInfo signedInfo = signature.getSignedInfo();

        String canonicalization = signedInfo.getCanonicalizationMethod().getAlgorithm();
        if (!SignaturePolicy.CANONICALIZATION.contains(canonicalization)) {
            return "Disallowed canonicalization method: " + canonicalization;
        }
        String signatureMethod = signedInfo.getSignatureMethod().getAlgorithm();
        if (!SignaturePolicy.SIGNATURE_METHODS.contains(signatureMethod)) {
            return "Disallowed signature method: " + signatureMethod;
        }

        List<Reference> references = signedInfo.getReferences();
        if (references.size() != 1) {
            return "Expected exactly one Reference, found " + references.size();
        }
        Reference reference = references.getFirst();

        String digestMethod = reference.getDigestMethod().getAlgorithm();
        if (!SignaturePolicy.DIGEST_METHODS.contains(digestMethod)) {
            return "Disallowed digest method: " + digestMethod;
        }
        List<Transform> transforms = reference.getTransforms();
        for (int i = 0; i < transforms.size(); i++) {
            if (!SignaturePolicy.allowedTransform(transforms.get(i).getAlgorithm(), i, transforms.size())) {
                return "Disallowed transform sequence";
            }
        }

        String uri = reference.getURI();
        if (uri == null || uri.length() < 2 || uri.charAt(0) != '#') {
            return "Reference URI must be a same-document Id reference";
        }
        String id = uri.substring(1);
        IdLookup lookup = new IdLookup(id);
        if (!lookup.scan(document.getDocumentElement())) {
            return "Multiple elements with Id='" + id + "' found (possible signature wrapping)";
        }
        Element target = lookup.target;
        if (target == null) {
            return "Signed element with Id='" + id + "' not found";
        }
        if (signatureElement.getParentNode() != target.getParentNode()) {
            return "Signature is not a sibling of the signed element (possible signature wrapping)";
        }
        target.setIdAttribute(ID_ATTRIBUTE, true);
        return null;
    }

    // ------------------------------------------------------------------
    // DOM lookups (replaces XPath/DTM; supports every fiscal document type)
    // ------------------------------------------------------------------

    /**
     * Selects the signing target without assuming a fiscal document type or identifier prefix.
     *
     * @param document customized XML document
     * @return the first element bearing an {@code Id} attribute, including the root
     * @throws XmlSignatureException if no element carries the attribute
     */
    private static Element findElementWithId(Document document) {
        Element found = scanForIdAttribute(document.getDocumentElement());
        if (found == null) {
            throw new XmlSignatureException("No element with an 'Id' attribute found; the XML is not signable");
        }
        return found;
    }

    /**
     * Visits an element before its children so signing follows document order.
     *
     * @param element root of the subtree to inspect
     * @return the first element with an {@code Id} attribute, or {@code null} if absent
     */
    private static @Nullable Element scanForIdAttribute(Element element) {
        if (element.hasAttribute(ID_ATTRIBUTE)) {
            return element;
        }
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                Element found = scanForIdAttribute((Element) child);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    /**
     * Finds a reference target across the document and stops on the second match.
     * A completed scan with no target distinguishes a missing identifier from a duplicate.
     */
    private static final class IdLookup {
        /** Reference fragment without its leading hash. */
        private final String id;
        /** First matching element, or {@code null} until one is found. */
        private @Nullable Element target;

        /**
         * Starts a document-wide search for a single identifier.
         *
         * @param id nonempty identifier taken from the reference URI
         */
        private IdLookup(String id) {
            this.id = id;
        }

        /**
         * Accumulates matches while descending through element children.
         *
         * @param element root of the subtree to examine
         * @return {@code false} as soon as a second match is found, otherwise {@code true}
         */
        private boolean scan(Element element) {
            if (id.equals(element.getAttribute(ID_ATTRIBUTE))) {
                if (target != null) {
                    return false;
                }
                target = element;
            }
            for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
                if (child instanceof Element nested && !scan(nested)) {
                    return false;
                }
            }
            return true;
        }
    }

    /**
     * Selects the first X.509 public key from the embedded signature for integrity checks.
     * It enforces the RSA modulus length threshold without assessing certificate trust.
     */
    private static final class EmbeddedCertificateKeySelector extends KeySelector {

        /**
         * Returns the first certificate's public key in {@code X509Data} order.
         *
         * @param keyInfo embedded key information supplied by the provider
         * @param purpose intended use of the key
         * @param method  algorithm requested by the provider
         * @param context validation context for the current signature
         * @return the public key used to verify the signature
         * @throws KeySelectorException if no certificate is available or its RSA modulus is
         *         shorter than {@value XmlSigner#MIN_RSA_KEY_BITS} bits
         */
        @Override
        public KeySelectorResult select(
                @Nullable KeyInfo keyInfo,
                Purpose purpose,
                AlgorithmMethod method,
                XMLCryptoContext context
        ) throws KeySelectorException {
            if (keyInfo == null) {
                throw new KeySelectorException("No KeyInfo found");
            }
            for (XMLStructure structure : keyInfo.getContent()) {
                if (structure instanceof X509Data x509Data) {
                    for (Object item : x509Data.getContent()) {
                        if (item instanceof X509Certificate certificate) {
                            PublicKey publicKey = certificate.getPublicKey();
                            if (publicKey instanceof RSAPublicKey rsa
                                    && rsa.getModulus().bitLength() < MIN_RSA_KEY_BITS) {
                                throw new KeySelectorException("RSA key below " + MIN_RSA_KEY_BITS + " bits");
                            }
                            return () -> publicKey;
                        }
                    }
                }
            }
            throw new KeySelectorException("No X509Certificate found in KeyInfo");
        }
    }
}

