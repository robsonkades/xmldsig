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

import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.Text;

/**
 * Creates {@link DocumentCustomizer} instances that remove structural whitespace before signing.
 * A whitespace-only text node is removed if its parent has an element child. Leaf text and
 * CDATA sections survive. The rule also applies to mixed content and ignores {@code xml:space}.
 *
 * <p>Whitespace can contribute to the digest. Use minification only when the removed text
 * is insignificant to the application.
 *
 * @see DocumentCustomizer#andThen(DocumentCustomizer)
 */
public final class XmlMinify {

    /** Restricts use to the static customizer factories. */
    private XmlMinify() {
        // empty constructor
    }

    /**
     * Removes structural whitespace and comments. Equivalent to {@code minify(true)}.
     *
     * @return a customizer that removes structural whitespace and comments
     */
    public static DocumentCustomizer minify() {
        return minify(true);
    }

    /**
     * Removes structural whitespace below the document element and optionally removes
     * comments in that subtree.
     *
     * <p>Passing {@code false} leaves existing comments available to subsequent customizers.
     * {@link XmlSigner} already skips comments while parsing and omits them during serialization.
     *
     * @param removeComments whether to remove comment nodes from the DOM
     * @return a customizer that applies the selected cleanup in place
     */
    public static DocumentCustomizer minify(boolean removeComments) {
        return document -> {
            Element root = document.getDocumentElement();
            if (root != null) {
                cleanSubtree(root, removeComments);
            }
        };
    }

    /**
     * Cleans descendants in place, deciding once per parent whether whitespace can be removed.
     *
     * @param node           parent whose children are examined
     * @param removeComments whether to remove comments alongside whitespace
     */
    private static void cleanSubtree(Node node, boolean removeComments) {
        // Computed once per parent instead of once per text node (was O(n^2)).
        boolean hasElementChild = false;
        for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                hasElementChild = true;
                break;
            }
        }
        Node child = node.getFirstChild();
        while (child != null) {
            Node next = child.getNextSibling();
            switch (child.getNodeType()) {
                case Node.ELEMENT_NODE -> cleanSubtree(child, removeComments);
                case Node.TEXT_NODE -> {
                    if (hasElementChild && isWhitespaceOnly(((Text) child).getData())) {
                        node.removeChild(child);
                    }
                }
                case Node.COMMENT_NODE -> {
                    if (removeComments) {
                        node.removeChild(child);
                    }
                }
                default -> {
                    // keep everything else
                }
            }
            child = next;
        }
    }

    /**
     * Tests text nodes using the XML whitespace range expected from the parser.
     *
     * @param s text node value
     * @return {@code true} for absent or empty text or when every character is at most U+0020
     */
    private static boolean isWhitespaceOnly(String s) {
        if (s == null || s.isEmpty()) {
            return true;
        }
        for (int i = 0, length = s.length(); i < length; i++) {
            if (s.charAt(i) > ' ') { // anything above ' ' is not XML whitespace (space, tab, cr, lf)
                return false;
            }
        }
        return true;
    }
}
