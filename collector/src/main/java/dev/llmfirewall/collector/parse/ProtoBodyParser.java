package dev.llmfirewall.collector.parse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.BinaryNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.UnknownFieldSet;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Decodes protobuf bodies without their schema into a JSON tree, so they are labeled,
 * scanned and surveyed like JSON. The claude.ai app sends its conversations this way,
 * over Connect RPC.
 * <ul>
 *   <li>A message becomes an object keyed {@code f<field number>}. A field that occurs
 *       more than once becomes an array.</li>
 *   <li>Varints and fixed-width numbers become numbers, read as signed.</li>
 *   <li>Length-delimited values have no type on the wire. One that is text (valid UTF-8
 *       without control characters other than tab, newline and carriage return) becomes
 *       a string, unless it starts with the tag of field 1 and parses as a message:
 *       wrappers around one text field look like text otherwise. Other values that parse
 *       become nested objects, to {@link #MAX_DEPTH} levels; the rest become binary
 *       nodes, which nothing scans.</li>
 *   <li>{@code application/connect+proto} is a sequence of enveloped frames: the result
 *       is an array of their messages. End-of-stream frames hold JSON trailers and are
 *       left out. A frame Connect compressed is decoded with the coding its
 *       {@code Connect-Content-Encoding} header names.</li>
 * </ul>
 * Thread-safe.
 */
public final class ProtoBodyParser {

    /** Nesting levels decoded; deeper length-delimited values stay strings or binary. */
    static final int MAX_DEPTH = 32;

    private static final Set<String> UNARY = Set.of("application/proto", "application/x-protobuf");
    /** The media type of a Connect stream of protobuf messages. */
    public static final String CONNECT_STREAM = "application/connect+proto";

    private static final int FLAG_COMPRESSED = 0x01;
    private static final int FLAG_END_STREAM = 0x02;
    /** Bytes before each Connect frame's message: one flag byte and a four-byte length. */
    static final int ENVELOPE_HEADER = 5;
    private static final byte FIELD_1_LENGTH_DELIMITED = 0x0A;

    /**
     * @param tree     the decoded body
     * @param complete false if a stream ended inside a frame; the frames before it are in the tree
     */
    public record Result(JsonNode tree, boolean complete) {}

    private final ContentDecoder frameDecoder;

    /** @param frameDecoder undoes the compression of Connect stream frames */
    public ProtoBodyParser(ContentDecoder frameDecoder) {
        this.frameDecoder = frameDecoder;
    }

    /** Whether a media type (lower-cased, without parameters) is a protobuf type this parser reads. */
    public static boolean supports(String mediaType) {
        return UNARY.contains(mediaType) || mediaType.equals(CONNECT_STREAM);
    }

    /**
     * Whether a body starts like a Connect stream: a full frame header whose flag byte
     * has no bits beyond compressed and end-of-stream. Text never starts with such a byte.
     */
    public static boolean isConnectStream(byte[] decoded) {
        return decoded.length >= ENVELOPE_HEADER && (decoded[0] & ~(FLAG_COMPRESSED | FLAG_END_STREAM)) == 0;
    }

    /**
     * @param decoded   the body after content decoding
     * @param mediaType a type {@link #supports} accepts
     * @param frameEncoding the {@code Connect-Content-Encoding} header value, or null
     * @throws ParseException {@code proto:syntax} if a message is not valid protobuf,
     *     {@code proto:compressed} for a compressed frame without a frame encoding, or a
     *     {@link ContentDecoder#decode} code for a frame that does not decode
     */
    public Result parse(byte[] decoded, String mediaType, String frameEncoding) throws ParseException {
        if (!mediaType.equals(CONNECT_STREAM)) {
            return new Result(message(decoded), true);
        }
        final ArrayNode frames = JsonNodeFactory.instance.arrayNode();
        final ByteBuffer in = ByteBuffer.wrap(decoded);
        while (in.hasRemaining()) {
            if (in.remaining() < ENVELOPE_HEADER) {
                return new Result(frames, false);
            }
            final int flags = in.get() & 0xFF;
            final long length = in.getInt() & 0xFFFFFFFFL;
            if (length > in.remaining()) {
                return new Result(frames, false);
            }
            byte[] frame = new byte[(int) length];
            in.get(frame);
            if ((flags & FLAG_END_STREAM) != 0) {
                continue;
            }
            if ((flags & FLAG_COMPRESSED) != 0) {
                if (frameEncoding == null) {
                    throw new ParseException("proto:compressed");
                }
                final ContentDecoder.Decoded inflated = frameDecoder.decode(frame, frameEncoding);
                if (inflated.truncated() || inflated.incomplete()) {
                    return new Result(frames, false);
                }
                frame = inflated.data();
            }
            frames.add(message(frame));
        }
        return new Result(frames, true);
    }

    private static ObjectNode message(byte[] data) throws ParseException {
        try {
            return object(UnknownFieldSet.parseFrom(data), 1);
        } catch (InvalidProtocolBufferException e) {
            throw new ParseException("proto:syntax");
        }
    }

    private static ObjectNode object(UnknownFieldSet fields, int depth) {
        final ObjectNode out = JsonNodeFactory.instance.objectNode();
        for (Map.Entry<Integer, UnknownFieldSet.Field> entry : fields.asMap().entrySet()) {
            final UnknownFieldSet.Field field = entry.getValue();
            final List<JsonNode> values = new ArrayList<>();
            field.getVarintList().forEach(v -> values.add(JsonNodeFactory.instance.numberNode(v)));
            field.getFixed32List().forEach(v -> values.add(JsonNodeFactory.instance.numberNode(v)));
            field.getFixed64List().forEach(v -> values.add(JsonNodeFactory.instance.numberNode(v)));
            field.getLengthDelimitedList().forEach(v -> values.add(lengthDelimited(v, depth)));
            field.getGroupList().forEach(v -> values.add(object(v, depth + 1)));
            final String key = "f" + entry.getKey();
            if (values.size() == 1) {
                out.set(key, values.get(0));
            } else {
                out.putArray(key).addAll(values);
            }
        }
        return out;
    }

    private static JsonNode lengthDelimited(ByteString bytes, int depth) {
        final String text = text(bytes);
        if (depth < MAX_DEPTH && !bytes.isEmpty() && (text == null || bytes.byteAt(0) == FIELD_1_LENGTH_DELIMITED)) {
            try {
                return object(UnknownFieldSet.parseFrom(bytes), depth + 1);
            } catch (InvalidProtocolBufferException e) {
                // Not a message: a string or bytes.
            }
        }
        return text != null ? TextNode.valueOf(text) : BinaryNode.valueOf(bytes.toByteArray());
    }

    /** The bytes as a string if they are text, else null. */
    private static String text(ByteString bytes) {
        final CharBuffer chars;
        try {
            chars = StandardCharsets.UTF_8.newDecoder().decode(bytes.asReadOnlyByteBuffer());
        } catch (CharacterCodingException e) {
            return null;
        }
        for (int i = 0; i < chars.length(); i++) {
            final char c = chars.charAt(i);
            if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F) {
                return null;
            }
        }
        return chars.toString();
    }
}
