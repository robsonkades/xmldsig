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
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.jspecify.annotations.Nullable;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

/**
 * Serializes the document element and its descendants as compact UTF-8 fiscal XML.
 * The serializer adds no declaration or indentation and omits comments. It preserves
 * CDATA sections and processing instructions inside the root.
 *
 * <p>Text and attribute values use different escaping rules. Character references
 * preserve carriage returns in text and tabs, line feeds and carriage returns in
 * attributes across a subsequent XML parse.
 *
 * <p>Each call uses its own buffer. Stream output drains in 8 KiB chunks. Array and
 * string output can borrow a shared scratch array or count bytes to size a fresh array.
 */
final class DomSerializer {

    /** Estimated output size in bytes at which scratch array reuse is considered. */
    private static final int SIZING_THRESHOLD = 64 * 1024;
    /** Maximum retained scratch capacity in bytes. */
    private static final int MAX_SCRATCH = 2 * 1024 * 1024;
    /** Zero-capacity array for a counting pass or an empty result. */
    private static final byte[] EMPTY = new byte[0];
    // EMPTY means unallocated. Null means an operation currently owns the array.
    /** Single scratch array available for borrowing, or {@code null} while in use. */
    private static final AtomicReference<@Nullable byte[]> SCRATCH = new AtomicReference<>(EMPTY);
    /** Opening delimiter for a CDATA section. */
    private static final byte[] CDATA_START = ascii("<![CDATA[");
    /** Closing delimiter for a CDATA section. */
    private static final byte[] CDATA_END = ascii("]]>");
    /** Entity reference for an ampersand. */
    private static final byte[] AMP = ascii("&amp;");
    /** Entity reference for a less-than sign. */
    private static final byte[] LT = ascii("&lt;");
    /** Entity reference for a greater-than sign in text. */
    private static final byte[] GT = ascii("&gt;");
    /** Entity reference for a double quote in an attribute. */
    private static final byte[] QUOT = ascii("&quot;");
    /** Character reference preserving carriage returns across XML line ending normalization. */
    private static final byte[] CR_REF = ascii("&#xD;");
    /** Character reference preserving an attribute tab. */
    private static final byte[] TAB_REF = ascii("&#x9;");
    /** Character reference preserving an attribute line feed. */
    private static final byte[] LF_REF = ascii("&#xA;");

    /** Restricts use to the stateless serialization entry points. */
    private DomSerializer() {
    }

    /**
     * Pre-encodes a markup constant whose ASCII and UTF-8 bytes coincide.
     *
     * @param s ASCII markup
     * @return bytes ready for direct output
     */
    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Writes the root subtree and flushes the destination without closing it.
     * A document without a root leaves the destination untouched.
     *
     * @param document DOM to serialize
     * @param out      caller-owned destination
     * @throws IOException if writing or flushing fails
     */
    static void write(Document document, OutputStream out) throws IOException {
        Element root = document.getDocumentElement();
        if (root == null) {
            return;
        }
        Buffer buffer = new Buffer(out);
        writeElement(root, buffer);
        buffer.finish();
    }

    /**
     * Encodes the root subtree into an array independent of any borrowed storage.
     *
     * @param document          DOM to serialize
     * @param inputLength       original input length in bytes, used for sizing
     * @param certificateLength Base64 certificate length in ASCII characters
     * @return UTF-8 output, empty for a document without a root
     * @throws IOException if the shared serialization routine encounters an I/O error
     */
    static byte[] writeToBytes(Document document, int inputLength, int certificateLength) throws IOException {
        return encode(document, inputLength, certificateLength, Buffer::toByteArray);
    }

    /**
     * Decodes the populated region of the UTF-8 buffer before releasing borrowed storage.
     *
     * @param document          DOM to serialize
     * @param inputLength       original input length in bytes, used for sizing
     * @param certificateLength Base64 certificate length in ASCII characters
     * @return serialized XML text, empty for a document without a root
     * @throws IOException if the shared serialization routine encounters an I/O error
     */
    static String writeToString(Document document, int inputLength, int certificateLength) throws IOException {
        return encode(
                document, inputLength, certificateLength,
                buffer -> new String(buffer.data, 0, buffer.position, StandardCharsets.UTF_8)
        );
    }

    /**
     * Chooses initial storage based on the input and certificate sizes. If the scratch
     * array is unavailable or the estimate exceeds its cap, starts with a counting pass.
     * Clears used scratch bytes and releases the array even if conversion fails.
     *
     * @param <T>               result type produced by the finisher
     * @param document          DOM to serialize
     * @param inputLength       original input size in bytes
     * @param certificateLength Base64 certificate length in ASCII characters
     * @param finish            converts complete output without retaining borrowed storage
     * @return the result of the finisher
     * @throws IOException if the shared serialization routine encounters an I/O error
     */
    private static <T> T encode(
            Document document, int inputLength, int certificateLength,
            Function<Buffer, T> finish
    ) throws IOException {
        Element root = document.getDocumentElement();
        if (root == null) {
            return finish.apply(new Buffer(EMPTY));
        }
        long hint = (long) inputLength + certificateLength + 1536;
        if (hint < SIZING_THRESHOLD) {
            return encode(root, new Buffer(new byte[(int) hint]), finish);
        }
        // Never wait for a borrower. When busy or over the cap, count bytes first.
        byte[] scratch = hint <= MAX_SCRATCH ? SCRATCH.getAndSet(null) : null;
        if (scratch == null) {
            return encode(root, new Buffer(EMPTY), finish);
        }
        @Nullable Buffer buffer = null;
        try {
            if (scratch.length < hint) {
                scratch = new byte[(int) Math.min(MAX_SCRATCH, hint + hint / 8)];
            }
            buffer = new Buffer(scratch);
            return encode(root, buffer, finish);
        } finally {
            if (buffer != null) {
                Arrays.fill(scratch, 0, Math.min(buffer.position, scratch.length), (byte) 0);
            }
            SCRATCH.set(scratch);
        }
    }

    /**
     * Serializes once when the initial buffer fits. Otherwise the first pass determines
     * the exact byte count for a second pass over the same subtree.
     *
     * @param <T>    result type produced by the finisher
     * @param root   element to serialize
     * @param buffer initial fixed-capacity buffer
     * @param finish converts a complete buffer into the requested result
     * @return the result of the finisher
     * @throws IOException if writing the subtree fails
     */
    private static <T> T encode(Element root, Buffer buffer, Function<Buffer, T> finish) throws IOException {
        writeElement(root, buffer);
        // If customization or escaping exceeds the estimate, the same pass continues
        // counting. Only a fresh, exact-size array can be handed directly to the caller.
        if (buffer.position > buffer.data.length) {
            buffer = new Buffer(new byte[buffer.position]);
            writeElement(root, buffer);
            buffer.exact = true;
        }
        return finish.apply(buffer);
    }

    /**
     * Writes one subtree in DOM order. Empty elements use self-closing tags.
     *
     * @param element root of the subtree
     * @param out     stream, array or counting buffer
     * @throws IOException if the destination stream rejects a write
     */
    private static void writeElement(Element element, Buffer out) throws IOException {
        out.put((byte) '<');
        writeRaw(element.getNodeName(), out);
        NamedNodeMap attributes = element.getAttributes();
        for (int i = 0, n = attributes.getLength(); i < n; i++) {
            Attr attribute = (Attr) attributes.item(i);
            out.put((byte) ' ');
            writeRaw(attribute.getName(), out);
            out.put((byte) '=');
            out.put((byte) '"');
            writeEscaped(attribute.getValue(), true, out);
            out.put((byte) '"');
        }
        Node child = element.getFirstChild();
        if (child == null) {
            out.put((byte) '/');
            out.put((byte) '>');
            return;
        }
        out.put((byte) '>');
        for (; child != null; child = child.getNextSibling()) {
            switch (child.getNodeType()) {
                case Node.ELEMENT_NODE -> writeElement((Element) child, out);
                case Node.TEXT_NODE -> writeEscaped(child.getNodeValue(), false, out);
                case Node.PROCESSING_INSTRUCTION_NODE -> {
                    out.put((byte) '<');
                    out.put((byte) '?');
                    writeRaw(child.getNodeName(), out);
                    String data = child.getNodeValue();
                    if (!data.isEmpty()) {
                        out.put((byte) ' ');
                        writeRaw(data, out);
                    }
                    out.put((byte) '?');
                    out.put((byte) '>');
                }
                case Node.CDATA_SECTION_NODE -> {
                    out.put(CDATA_START);
                    writeRaw(child.getNodeValue(), out);
                    out.put(CDATA_END);
                }
                default -> {
                    // Comments are omitted. DTDs are disallowed.
                }
            }
        }
        out.put((byte) '<');
        out.put((byte) '/');
        writeRaw(element.getNodeName(), out);
        out.put((byte) '>');
    }

    /**
     * Escapes XML markup and protects whitespace that would be normalized on parsing.
     *
     * @param value       text or attribute value from the DOM
     * @param inAttribute whether the value appears inside double quotes
     * @param out         target buffer
     * @throws IOException if the destination stream rejects a write
     */
    private static void writeEscaped(String value, boolean inAttribute, Buffer out) throws IOException {
        for (int i = 0, n = value.length(); i < n; i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> out.put(AMP);
                case '<' -> out.put(LT);
                case '>' -> {
                    if (inAttribute) {
                        out.put((byte) '>');
                    } else {
                        out.put(GT);
                    }
                }
                case '"' -> {
                    if (inAttribute) {
                        out.put(QUOT);
                    } else {
                        out.put((byte) '"');
                    }
                }
                case '\r' -> out.put(CR_REF);
                case '\t' -> {
                    if (inAttribute) {
                        out.put(TAB_REF);
                    } else {
                        out.put((byte) '\t');
                    }
                }
                case '\n' -> {
                    if (inAttribute) {
                        out.put(LF_REF);
                    } else {
                        out.put((byte) '\n');
                    }
                }
                default -> i = putChar(value, i, c, out);
            }
        }
    }

    /**
     * Emits UTF-8 without escaping, for names, processing instructions and CDATA content.
     *
     * @param value text already suitable for its position in the XML
     * @param out   target buffer
     * @throws IOException if the destination stream rejects a write
     */
    private static void writeRaw(String value, Buffer out) throws IOException {
        for (int i = 0, n = value.length(); i < n; i++) {
            i = putChar(value, i, value.charAt(i), out);
        }
    }

    /**
     * Encodes one character, consuming a following low surrogate when it forms a pair.
     *
     * @param value source text
     * @param i     index of the current UTF-16 code unit
     * @param c     code unit at that index
     * @param out   target buffer
     * @return index of the last UTF-16 code unit consumed
     * @throws IOException if the destination stream rejects a write
     */
    private static int putChar(String value, int i, char c, Buffer out) throws IOException {
        if (c < 0x80) {
            out.put((byte) c);
            return i;
        }
        int codePoint = c;
        if (Character.isHighSurrogate(c) && i + 1 < value.length()
                && Character.isLowSurrogate(value.charAt(i + 1))) {
            codePoint = Character.toCodePoint(c, value.charAt(i + 1));
            i++;
        }
        if (codePoint < 0x800) {
            out.put((byte) (0xC0 | (codePoint >> 6)));
            out.put((byte) (0x80 | (codePoint & 0x3F)));
        } else if (codePoint < 0x10000) {
            out.put((byte) (0xE0 | (codePoint >> 12)));
            out.put((byte) (0x80 | ((codePoint >> 6) & 0x3F)));
            out.put((byte) (0x80 | (codePoint & 0x3F)));
        } else {
            out.put((byte) (0xF0 | (codePoint >> 18)));
            out.put((byte) (0x80 | ((codePoint >> 12) & 0x3F)));
            out.put((byte) (0x80 | ((codePoint >> 6) & 0x3F)));
            out.put((byte) (0x80 | (codePoint & 0x3F)));
        }
        return i;
    }

    /**
     * Accumulates output for a single pass. Stream buffers drain when full.
     * Array buffers keep counting beyond capacity so the next pass can allocate exactly
     * the required number of bytes.
     */
    private static final class Buffer {

        /** Destination for streamed output, or {@code null} for fixed-capacity output. */
        private final @Nullable OutputStream out;
        /** Working storage, possibly empty when only the encoded length is needed. */
        private final byte[] data;
        /** Pending stream bytes or total array bytes required, which can exceed capacity. */
        private int position;
        /** Whether the backing array is a fresh exact-size result that can escape to the caller. */
        private boolean exact;

        /**
         * Allocates an 8 KiB buffer that drains to a stream.
         *
         * @param out destination for completed chunks
         */
        Buffer(OutputStream out) {
            this.out = out;
            this.data = new byte[8192];
        }

        /**
         * Uses fixed storage and continues counting after it fills.
         *
         * @param data initial storage, possibly borrowed from the shared slot
         */
        Buffer(byte[] data) {
            this.out = null;
            this.data = data;
        }

        /**
         * Returns completed array output without exposing borrowed storage.
         *
         * @return the exact-size result or a copy of the populated region
         */
        byte[] toByteArray() {
            return exact ? data : Arrays.copyOf(data, position);
        }

        /**
         * Appends one byte or increments the required capacity during a counting pass.
         *
         * @param b encoded byte
         * @throws IOException if draining a full stream buffer fails
         * @throws ArithmeticException if the required array size exceeds the integer range
         */
        void put(byte b) throws IOException {
            if (position >= data.length) {
                if (out == null) {
                    position = Math.incrementExact(position);
                    return;
                }
                drain();
            }
            data[position++] = b;
        }

        /**
         * Appends a markup sequence, splitting it across stream chunks when necessary.
         * An undersized array counts the entire sequence without copying a partial prefix.
         *
         * @param bytes encoded markup
         * @throws IOException if draining a stream buffer fails
         * @throws ArithmeticException if the required array size exceeds the integer range
         */
        void put(byte[] bytes) throws IOException {
            if (out == null && data.length - position < bytes.length) {
                position = Math.addExact(position, bytes.length);
                return;
            }
            int offset = 0;
            while (offset < bytes.length) {
                if (position == data.length) {
                    drain();
                }
                int chunk = Math.min(bytes.length - offset, data.length - position);
                System.arraycopy(bytes, offset, data, position, chunk);
                position += chunk;
                offset += chunk;
            }
        }

        /**
         * Writes all pending bytes and resets the stream buffer for the next chunk.
         *
         * @throws IOException if the underlying write fails
         */
        private void drain() throws IOException {
            out.write(data, 0, position);
            position = 0;
        }

        /**
         * Drains any partial chunk and flushes the stream, leaving it open.
         *
         * @throws IOException if the final write or flush fails
         */
        void finish() throws IOException {
            if (out != null) {
                drain();
                out.flush();
            }
        }
    }
}
