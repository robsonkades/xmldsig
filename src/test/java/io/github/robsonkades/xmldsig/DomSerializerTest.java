package io.github.robsonkades.xmldsig;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Checks the UTF-8 output of {@link DomSerializer} independently of the signature provider. */
class DomSerializerTest {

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
     * Captures streamed output as UTF-8 for exact XML comparisons.
     *
     * @param document fixture DOM
     * @return serialized document element
     * @throws IOException if the serializer cannot write the document
     */
    private static String serialize(Document document) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DomSerializer.write(document, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    /**
     * Checks that text containing decoded markup characters reappears as XML entities.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("escapes & < > in text content")
    void escapesText() throws Exception {
        Document document = parse("<a>1 &amp; 2 &lt; 3 &gt; 4</a>");

        assertEquals("<a>1 &amp; 2 &lt; 3 &gt; 4</a>", serialize(document));
    }

    /**
     * Distinguishes attribute quoting from text escaping, including a literal greater-than sign.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("escapes & < and quotes in attribute values, keeping > literal")
    void escapesAttributes() throws Exception {
        Document document = parse("<a b=\"x &amp; y &lt; z &quot; w &gt; v\"/>");

        assertEquals("<a b=\"x &amp; y &lt; z &quot; w > v\"/>", serialize(document));
    }

    /**
     * Checks the compact representation of an element supplied with separate start and end tags.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("serializes an empty element as a self-closing tag")
    void selfClosesEmptyElement() throws Exception {
        Document document = parse("<a></a>");

        assertEquals("<a/>", serialize(document));
    }

    /**
     * Checks that markup inside a CDATA section passes through without entity substitution.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("preserves CDATA sections verbatim")
    void preservesCdata() throws Exception {
        Document document = parse("<a><![CDATA[<raw> & </raw>]]></a>");

        assertEquals("<a><![CDATA[<raw> & </raw>]]></a>", serialize(document));
    }

    /**
     * Checks that the writer discards a comment present in the source DOM while preserving adjacent text.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("drops comments during serialization")
    void dropsComments() throws Exception {
        Document document = parse("<a>text<!-- comment --></a>");

        assertEquals("<a>text</a>", serialize(document));
    }

    /**
     * Exercises two-byte and three-byte UTF-8 sequences in the same text node.
     *
     * @throws Exception if the fixture cannot be parsed or serialized
     */
    @Test
    @DisplayName("serializes multibyte UTF-8 characters correctly")
    void serializesUtf8() throws Exception {
        Document document = parse("<a>ção €</a>");

        assertEquals("<a>ção €</a>", serialize(document));
    }
}
