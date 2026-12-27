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

import java.util.Objects;

import org.w3c.dom.Document;

/**
 * Modifies a parsed XML {@link Document} before the signer selects its target.
 * The signer parses the input once and uses the same DOM for customization, signing
 * and serialization. Changes to the first {@code Id} attribute can change the target.
 *
 * <p>For example, when indentation is insignificant, remove it and set the version
 * on the NF-e element before computing the signature.
 *
 * <pre>{@code
 * DocumentCustomizer setVersion = doc ->
 *         ((org.w3c.dom.Element) doc.getElementsByTagNameNS(
 *                 "http://www.portalfiscal.inf.br/nfe", "infNFe").item(0))
 *                 .setAttribute("versao", "4.00");
 * DocumentCustomizer customize = XmlMinify.minify().andThen(setVersion);
 * byte[] signed = signer.sign(xmlBytes, customize);
 * }</pre>
 *
 * <p>Complete all changes before returning. If a customizer is shared across concurrent
 * signing calls, it must handle concurrent invocations on different documents.
 *
 * @see XmlSigner#sign(byte[], DocumentCustomizer)
 */
@FunctionalInterface
public interface DocumentCustomizer {

    /**
     * Applies this customization in place. An unchecked exception stops the signing
     * operation and propagates to the caller.
     *
     * @param document the parsed document for the current operation
     */
    void customize(Document document);

    /**
     * Composes two customizers on the same DOM, in invocation order.
     * If this customizer throws, the second one is skipped.
     *
     * @param next the customizer to apply after this one
     * @return a customizer that performs both steps
     * @throws NullPointerException if {@code next} is {@code null}
     */
    default DocumentCustomizer andThen(DocumentCustomizer next) {
        Objects.requireNonNull(next, "next must not be null");
        return document -> {
            customize(document);
            next.customize(document);
        };
    }
}
