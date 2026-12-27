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

import java.util.Set;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;

import org.jspecify.annotations.Nullable;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Checks the fiscal signature profile before the provider decodes embedded certificates.
 * Each preflight gets fresh counters for the entire signature subtree. The verifier
 * reuses the algorithm sets and transform rules on the unmarshalled signature.
 */
final class SignaturePolicy {
    /** Inclusive canonicalization methods accepted for signed information and references. */
    static final Set<String> CANONICALIZATION = Set.of(
            CanonicalizationMethod.INCLUSIVE, CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS);
    /** Signature algorithm URIs accepted during verification. */
    static final Set<String> SIGNATURE_METHODS = Set.of(SignatureMethod.RSA_SHA1, SignatureMethod.RSA_SHA256);
    /** Digest algorithm URIs accepted for the single reference. */
    static final Set<String> DIGEST_METHODS = Set.of(DigestMethod.SHA1, DigestMethod.SHA256);

    // Include any Object and KeyInfo children that Santuario would eagerly unmarshal.
    /** Remaining nodes, including the signature element and whitespace text nodes. */
    private int nodesLeft = 256;
    /** Remaining UTF-16 code units across node and attribute values. */
    private int charactersLeft = 128 * 1024;
    /** Remaining XMLDSig certificate elements allowed before decoding. */
    private int certificatesLeft = 8;

    /** Initializes the counters for one signature subtree. */
    private SignaturePolicy() {
    }

    /**
     * Checks subtree size, the order of signed information fields, permitted algorithms
     * and the presence of exactly one local reference. Resolution of the target and
     * validation of the signature value occur later.
     *
     * @param signature XMLDSig signature element to inspect
     * @return the first rejection reason, or {@code null} to proceed with unmarshalling
     */
    static @Nullable String preflight(Element signature) {
        if (!new SignaturePolicy().withinBudget(signature)) {
            return "Signature exceeds fiscal profile limits";
        }
        Element info = nextElement(signature.getFirstChild());
        if (!is(info, "SignedInfo")) {
            return "Expected SignedInfo";
        }
        Element canonicalization = nextElement(info.getFirstChild());
        if (!is(canonicalization, "CanonicalizationMethod")
                || !CANONICALIZATION.contains(canonicalization.getAttribute("Algorithm"))) {
            return "Disallowed canonicalization method";
        }
        Element method = nextElement(canonicalization.getNextSibling());
        if (!is(method, "SignatureMethod") || !SIGNATURE_METHODS.contains(method.getAttribute("Algorithm"))) {
            return "Disallowed signature method";
        }
        Element reference = nextElement(method.getNextSibling());
        if (!is(reference, "Reference") || nextElement(reference.getNextSibling()) != null) {
            return "Expected exactly one Reference";
        }
        String uri = reference.getAttribute("URI");
        if (uri.length() < 2 || uri.charAt(0) != '#') {
            return "Reference URI must be a same-document Id reference";
        }
        Element digest = nextElement(reference.getFirstChild());
        if (is(digest, "Transforms")) {
            Element first = nextElement(digest.getFirstChild());
            if (!is(first, "Transform")) {
                return "Expected Transform";
            }
            Element second = nextElement(first.getNextSibling());
            if (!allowedTransform(first.getAttribute("Algorithm"), 0, second == null ? 1 : 2)) {
                return "Disallowed transform sequence";
            }
            if (second != null && (!is(second, "Transform")
                    || !allowedTransform(second.getAttribute("Algorithm"), 1, 2)
                    || nextElement(second.getNextSibling()) != null)) {
                return "Disallowed transform sequence";
            }
            digest = nextElement(digest.getNextSibling());
        }
        if (!is(digest, "DigestMethod") || !DIGEST_METHODS.contains(digest.getAttribute("Algorithm"))) {
            return "Disallowed digest method";
        }
        return null;
    }

    // Only the last transform writes directly to the digest. Earlier C14N would
    // materialize octets and require another parse for the next node transform.
    /**
     * Checks one position in a sequence of at most two transforms.
     * The enveloped transform can only come first and canonicalization can only come last.
     * Either transform may appear alone.
     *
     * @param algorithm transform algorithm URI
     * @param index     zero-based position in the sequence
     * @param count     number of transforms in the reference
     * @return whether the algorithm is allowed at this position
     */
    static boolean allowedTransform(String algorithm, int index, int count) {
        return count <= 2 && (index == 0 && Transform.ENVELOPED.equals(algorithm)
                || index == count - 1 && CANONICALIZATION.contains(algorithm));
    }

    /**
     * Charges each visited node, its attribute values and any certificate element against
     * this instance's remaining limits. Stops at the first exceeded limit.
     *
     * @param node root of the subtree to count
     * @return whether the entire subtree fits within all three limits
     */
    private boolean withinBudget(Node node) {
        if (--nodesLeft < 0) {
            return false;
        }
        if (node instanceof Element element) {
            if (is(element, "X509Certificate") && --certificatesLeft < 0) {
                return false;
            }
            if (element.hasAttributes()) {
                var attributes = element.getAttributes();
                for (int i = 0; i < attributes.getLength(); i++) {
                    charactersLeft -= attributes.item(i).getNodeValue().length();
                    if (charactersLeft < 0) {
                        return false;
                    }
                }
            }
        } else if (node.getNodeValue() != null) {
            charactersLeft -= node.getNodeValue().length();
            if (charactersLeft < 0) {
                return false;
            }
        }
        for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!withinBudget(child)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Skips non-element siblings such as indentation text.
     *
     * @param node first node to consider, or {@code null} at the end of the list
     * @return the first element at or after the starting node, or {@code null} if absent
     */
    private static @Nullable Element nextElement(@Nullable Node node) {
        while (node != null && !(node instanceof Element)) {
            node = node.getNextSibling();
        }
        return node instanceof Element element ? element : null;
    }

    /**
     * Matches a signature element independently of its namespace prefix.
     *
     * @param element candidate element, possibly absent
     * @param name    expected local name
     * @return whether both the local name and XMLDSig namespace match
     */
    private static boolean is(@Nullable Element element, String name) {
        return element != null && name.equals(element.getLocalName())
                && XMLSignature.XMLNS.equals(element.getNamespaceURI());
    }
}
