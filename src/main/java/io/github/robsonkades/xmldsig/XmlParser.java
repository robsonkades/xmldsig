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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import org.jspecify.annotations.Nullable;
import org.w3c.dom.Document;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Parses namespace-aware DOM documents for signing and verification.
 * Each parse owns its builder. Idle builders are retained in separate queues for
 * small and large inputs. The queues limit retention while {@link XmlLimits}
 * controls admission to the operation.
 *
 * <p>Builders are discarded after parse failures and after inputs over 2 MiB.
 * A stream of unknown length may borrow from either queue. A builder borrowed
 * from the large queue stays in that tier even after parsing a small stream.
 */
final class XmlParser {
    /** Configured once and locked only during builder creation. */
    private static final DocumentBuilderFactory FACTORY = createFactory();
    /** Largest known input size in bytes eligible for the small builder queue. */
    private static final int SMALL_INPUT = 64 * 1024;
    /** Largest completed input size in bytes for which a builder can be retained. */
    private static final int MAX_POOLED_INPUT = 2 * 1024 * 1024;
    /** Idle builders for short documents and streams of unknown length. */
    private static final ArrayBlockingQueue<DocumentBuilder> SMALL =
            new ArrayBlockingQueue<>(Math.max(8, Runtime.getRuntime().availableProcessors() * 2));
    // One slot repeatedly reallocates Xerces' text buffers under concurrent verification.
    // Keep this tier independent of the machine's CPU count and the number of virtual threads.
    /** Idle builders that may retain larger parser buffers. */
    private static final ArrayBlockingQueue<DocumentBuilder> LARGE = new ArrayBlockingQueue<>(4);

    // Xerces' default handler also writes malformed input diagnostics to System.err.
    /** Propagates parser errors to the caller without printing diagnostics. */
    private static final DefaultHandler ERRORS = new DefaultHandler() {
        @Override
        public void error(SAXParseException e) throws SAXException {
            throw e;
        }

        @Override
        public void fatalError(SAXParseException e) throws SAXException {
            throw e;
        }
    };

    /** Keeps parser configuration and builder reuse behind the static parse methods. */
    private XmlParser() {
    }

    /**
     * Validates the complete byte count before acquiring a builder.
     *
     * @param input  XML bytes to parse
     * @param limits input size policy
     * @return a new namespace-aware document
     * @throws XmlSignatureException if the array is {@code null}, empty, oversized or cannot be parsed
     */
    static Document parse(byte[] input, XmlLimits limits) {
        if (input == null || input.length == 0) {
            throw new XmlSignatureException("XML must not be null or empty");
        }
        limits.checkSize(input.length);
        return parse(new ByteArrayInputStream(input), input.length);
    }

    /**
     * Parses an input of unknown length through a byte-limited wrapper.
     * The caller retains ownership of the underlying stream.
     *
     * @param input  XML stream to consume
     * @param limits byte limit enforced during reads
     * @return a new namespace-aware document
     * @throws NullPointerException if {@code input} is {@code null}
     * @throws XmlSignatureException if the input exceeds the limit or cannot be read or parsed
     */
    static Document parse(InputStream input, XmlLimits limits) {
        return parse(new BoundedInput(input, limits), 0);
    }

    /**
     * Borrows or creates a builder and returns it to an appropriate queue after a
     * successful parse when the actual input size allows reuse.
     *
     * @param input  byte array stream or bounded caller stream
     * @param length known input size in bytes, or zero for a bounded stream
     * @return the parsed DOM
     * @throws XmlSignatureException if builder creation, reading or parsing fails
     */
    private static Document parse(InputStream input, int length) {
        @Nullable DocumentBuilder builder = null;
        boolean large = false;
        if (length == 0 || (length > SMALL_INPUT && length <= MAX_POOLED_INPUT)) {
            builder = LARGE.poll();
            large = builder != null;
        }
        if (builder == null && length <= SMALL_INPUT) {
            builder = SMALL.poll();
        }
        if (builder == null) {
            builder = newBuilder();
        }
        builder.setErrorHandler(ERRORS);
        try {
            Document document = builder.parse(input);
            // On failure Xerces can still own the partial tree. On success a large text
            // node can leave an expanded backing array even after reset().
            long consumed = input instanceof BoundedInput source ? source.consumed : length;
            if (consumed <= MAX_POOLED_INPUT) {
                builder.reset();
                (large || consumed > SMALL_INPUT ? LARGE : SMALL).offer(builder);
            }
            return document;
        } catch (SAXException e) {
            throw new XmlSignatureException("Malformed XML content", e);
        } catch (IOException e) {
            throw new XmlSignatureException("I/O error reading XML", e);
        }
    }

    /**
     * Serializes builder creation while allowing independent parsers to run concurrently.
     *
     * @return a builder configured by the shared factory
     * @throws XmlSignatureException if the factory cannot create a builder
     */
    private static DocumentBuilder newBuilder() {
        try {
            // JAXP configuration can be mutated during creation. Parsing stays outside the lock.
            synchronized (FACTORY) {
                return FACTORY.newDocumentBuilder();
            }
        } catch (ParserConfigurationException e) {
            throw new XmlSignatureException("Failed to create DocumentBuilder", e);
        }
    }

    /**
     * Configures the JDK namespace-aware parser to reject document type declarations,
     * skip comments, disable XInclude and external entities, and reset its symbol table on reuse.
     *
     * @return the configured DOM factory
     * @throws XmlSignatureException if the parser cannot apply a required feature
     */
    private static DocumentBuilderFactory createFactory() {
        // The JDK parser supports resetting its symbol table on each reuse.
        DocumentBuilderFactory factory = DocumentBuilderFactory.newDefaultNSInstance();
        factory.setIgnoringComments(true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        try {
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://apache.org/xml/features/dom/defer-node-expansion", false);
            factory.setFeature("jdk.xml.resetSymbolTable", true);
        } catch (ParserConfigurationException e) {
            throw new XmlSignatureException("Error configuring DocumentBuilderFactory", e);
        }
        return factory;
    }

    // InputStream's default close does nothing. The caller owns the underlying stream.
    /**
     * Counts bytes while keeping the caller's stream open. At the exact input limit,
     * the next read probes for end of stream so a complete XML prefix cannot hide overflow.
     */
    private static final class BoundedInput extends InputStream {
        /** Source owned by the caller. */
        private final InputStream input;
        /** Input size policy for this parse. */
        private final XmlLimits limits;
        /** Bytes delivered to the parser, excluding any overflow probe. */
        private long consumed;

        /**
         * Wraps the source without consuming bytes.
         *
         * @param input  underlying XML stream
         * @param limits size policy for the document
         * @throws NullPointerException if {@code input} is {@code null}
         */
        BoundedInput(InputStream input, XmlLimits limits) {
            this.input = Objects.requireNonNull(input, "input must not be null");
            this.limits = limits;
        }

        /**
         * Reads a byte, checking for overflow even at the exact limit.
         *
         * @return the next unsigned byte or {@code -1} at end of stream
         * @throws IOException if the source read fails
         * @throws XmlSignatureException if a byte exists beyond the ceiling
         */
        @Override
        public int read() throws IOException {
            int value = input.read();
            if (value != -1) {
                if (consumed == limits.maxInputBytes) {
                    throw limits.tooLarge();
                }
                consumed++;
            }
            return value;
        }

        /**
         * Restricts the read to the remaining allowance. At the limit, a nonempty request
         * probes for end of stream without passing an excess byte to the parser.
         *
         * @param bytes  destination buffer
         * @param offset first destination index
         * @param length maximum number of bytes requested
         * @return bytes read, zero for an empty request or {@code -1} at end of stream
         * @throws IOException if the source read fails
         * @throws XmlSignatureException if a byte exists beyond the ceiling
         */
        @Override
        public int read(byte[] bytes, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, bytes.length);
            if (length == 0) {
                return 0;
            }
            long remaining = limits.maxInputBytes - consumed;
            if (remaining == 0) {
                return read(); // probe for EOF without accepting a truncated XML prefix
            }
            int count = input.read(bytes, offset, (int) Math.min(length, remaining));
            if (count > 0) {
                consumed += count;
            }
            return count;
        }
    }
}
