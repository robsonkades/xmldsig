package io.github.robsonkades.xmldsig;

import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Checks composition order, shared DOM identity and argument validation for {@link DocumentCustomizer}. */
class DocumentCustomizerTest {

    /**
     * Creates an empty DOM for observing customizer effects in isolation.
     *
     * @return a fresh document with no root element
     * @throws Exception if the DOM builder cannot be created
     */
    private static Document newDocument() throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
    }

    /**
     * Uses an invocation log to check the order of the composed callbacks.
     *
     * @throws Exception if the test document cannot be created
     */
    @Test
    @DisplayName("andThen runs this customizer before the next one")
    void andThenRunsInOrder() throws Exception {
        List<String> order = new ArrayList<>();
        DocumentCustomizer first = document -> order.add("first");
        DocumentCustomizer second = document -> order.add("second");

        first.andThen(second).customize(newDocument());

        assertEquals(List.of("first", "second"), order);
    }

    /**
     * Observes both attribute changes through the original root element.
     *
     * @throws Exception if the test document cannot be created
     */
    @Test
    @DisplayName("andThen applies both mutations to the same document")
    void andThenAppliesBothMutations() throws Exception {
        Document document = newDocument();
        Element root = document.createElement("root");
        document.appendChild(root);

        DocumentCustomizer setA = doc -> doc.getDocumentElement().setAttribute("a", "1");
        DocumentCustomizer setB = doc -> doc.getDocumentElement().setAttribute("b", "2");

        setA.andThen(setB).customize(document);

        assertEquals("1", root.getAttribute("a"));
        assertEquals("2", root.getAttribute("b"));
    }

    /** Checks that a missing second step fails at composition time, before a document is supplied. */
    @Test
    @DisplayName("andThen rejects a null next customizer")
    void andThenRejectsNull() {
        DocumentCustomizer customizer = document -> {
        };

        assertThrows(NullPointerException.class, () -> customizer.andThen(null));
    }
}
