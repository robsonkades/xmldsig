package io.github.robsonkades.xmldsig;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exercises {@link XmlMinify} on a DOM that retains comments and indentation. */
class XmlMinifyTest {

    /**
     * Builds a namespace-aware DOM independently of the signing parser so the test
     * can inspect comments and whitespace before any cleanup.
     *
     * @param xml XML fragment to use as a document
     * @return the parsed fixture
     * @throws Exception if parser creation or parsing fails
     */
    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Inspects the immediate children of a minified element.
     *
     * @param node parent to inspect
     * @return whether at least one direct child is a comment
     */
    private static boolean hasCommentChild(Node node) {
        for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.COMMENT_NODE) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks that only the two original elements remain in their original order.
     *
     * @throws Exception if the fixture cannot be parsed
     */
    @Test
    @DisplayName("removes whitespace-only text nodes between elements")
    void removesStructuralWhitespace() throws Exception {
        Document document = parse("<root>\n  <a>x</a>\n  <b>y</b>\n</root>");

        XmlMinify.minify().customize(document);

        NodeList children = document.getDocumentElement().getChildNodes();
        assertEquals(2, children.getLength());
        assertEquals("a", children.item(0).getNodeName());
        assertEquals("b", children.item(1).getNodeName());
    }

    /**
     * Exercises explicit comment removal on a DOM that still contains the input comment.
     *
     * @throws Exception if the fixture cannot be parsed
     */
    @Test
    @DisplayName("minify(true) removes XML comments")
    void removesComments() throws Exception {
        Document document = parse("<root><a>x</a><!-- drop me --></root>");

        XmlMinify.minify(true).customize(document);

        assertFalse(hasCommentChild(document.getDocumentElement()));
    }

    /**
     * Checks comment retention before any signing or serialization step can remove the comment.
     *
     * @throws Exception if the fixture cannot be parsed
     */
    @Test
    @DisplayName("minify(false) preserves XML comments")
    void keepsCommentsWhenRequested() throws Exception {
        Document document = parse("<root><a>x</a><!-- keep me --></root>");

        XmlMinify.minify(false).customize(document);

        assertTrue(hasCommentChild(document.getDocumentElement()));
    }

    /**
     * Checks that minification leaves a leaf element's value intact.
     *
     * @throws Exception if the fixture cannot be parsed
     */
    @Test
    @DisplayName("preserves meaningful leaf text content")
    void preservesLeafText() throws Exception {
        Document document = parse("<root>\n  <a>hello</a>\n</root>");

        XmlMinify.minify().customize(document);

        Element a = (Element) document.getElementsByTagName("a").item(0);
        assertEquals("hello", a.getTextContent());
    }
}
