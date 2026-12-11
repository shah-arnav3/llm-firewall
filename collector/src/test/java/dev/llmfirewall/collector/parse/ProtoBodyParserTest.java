package dev.llmfirewall.collector.parse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.protobuf.ByteString;
import com.google.protobuf.UnknownFieldSet;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;

class ProtoBodyParserTest {

    private final ProtoBodyParser parser = new ProtoBodyParser(new ContentDecoder(1 << 20));

    private static UnknownFieldSet.Field text(String... values) {
        final UnknownFieldSet.Field.Builder field = UnknownFieldSet.Field.newBuilder();
        for (String v : values) {
            field.addLengthDelimited(ByteString.copyFromUtf8(v));
        }
        return field.build();
    }

    private static UnknownFieldSet.Field bytes(byte[] value) {
        return UnknownFieldSet.Field.newBuilder().addLengthDelimited(ByteString.copyFrom(value)).build();
    }

    private static UnknownFieldSet.Field varint(long value) {
        return UnknownFieldSet.Field.newBuilder().addVarint(value).build();
    }

    private static UnknownFieldSet message(int number, UnknownFieldSet.Field field) {
        return UnknownFieldSet.newBuilder().addField(number, field).build();
    }

    private JsonNode unary(UnknownFieldSet message) throws ParseException {
        final ProtoBodyParser.Result result = parser.parse(message.toByteArray(), "application/proto", null);
        assertTrue(result.complete());
        return result.tree();
    }

    private static byte[] frame(int flags, byte[] payload) {
        return ByteBuffer.allocate(5 + payload.length).put((byte) flags).putInt(payload.length).put(payload).array();
    }

    @Test
    void decodesNumbersStringsAndRepeatedFields() throws ParseException {
        final JsonNode tree = unary(UnknownFieldSet.newBuilder()
            .addField(1, text("hello world"))
            .addField(2, varint(150))
            .addField(3, text("a", "b"))
            .build());
        assertEquals("hello world", tree.get("f1").textValue());
        assertEquals(150, tree.get("f2").longValue());
        assertTrue(tree.get("f3").isArray());
        assertEquals("b", tree.get("f3").get(1).textValue());
    }

    @Test
    void decodesNestedMessages() throws ParseException {
        final UnknownFieldSet inner = UnknownFieldSet.newBuilder().addField(2, text("x")).addField(3, varint(1)).build();
        final JsonNode tree = unary(message(4, bytes(inner.toByteArray())));
        assertEquals("x", tree.at("/f4/f2").textValue());
    }

    @Test
    void aWrapperAroundOneTextFieldIsAMessageNotText() throws ParseException {
        final String text = "a prompt that is longer than thirty-one bytes, so its length byte is printable";
        final byte[] wrapper = message(1, text(text)).toByteArray();
        assertEquals(text, unary(message(5, bytes(wrapper))).at("/f5/f1").textValue());
    }

    @Test
    void textThatOnlyLooksLikeATagStaysText() throws ParseException {
        assertEquals("\nhello", unary(message(1, text("\nhello"))).get("f1").textValue());
    }

    @Test
    void otherBytesAreBinary() throws ParseException {
        assertTrue(unary(message(1, bytes(new byte[] {(byte) 0xFF, (byte) 0xFF}))).get("f1").isBinary());
    }

    @Test
    void nestingStopsAtTheDepthLimit() throws ParseException {
        UnknownFieldSet nested = message(1, text("deep"));
        for (int i = 0; i < ProtoBodyParser.MAX_DEPTH + 5; i++) {
            nested = message(2, bytes(nested.toByteArray()));
        }
        JsonNode node = unary(nested);
        int depth = 1;
        while (node.has("f2") && node.get("f2").isObject()) {
            node = node.get("f2");
            depth++;
        }
        assertEquals(ProtoBodyParser.MAX_DEPTH, depth);
        assertTrue(node.get("f2").isBinary());
    }

    @Test
    void rejectsInvalidProtobuf() {
        final ParseException e = assertThrows(ParseException.class,
                                              () -> parser.parse(new byte[] {0x0A, 0x05, 'a'}, "application/proto", null));
        assertEquals("proto:syntax", e.code());
    }

    @Test
    void readsConnectFramesAndSkipsTheEndOfStream() throws Exception {
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(frame(0, message(1, text("one")).toByteArray()));
        body.write(frame(0, message(1, text("two")).toByteArray()));
        body.write(frame(2, "{}".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        final ProtoBodyParser.Result result = parser.parse(body.toByteArray(), "application/connect+proto", null);
        assertTrue(result.complete());
        assertEquals(2, result.tree().size());
        assertEquals("two", result.tree().get(1).get("f1").textValue());
    }

    @Test
    void keepsTheFramesBeforeACutOne() throws Exception {
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(frame(0, message(1, text("one")).toByteArray()));
        final byte[] cut = frame(0, message(1, text("two")).toByteArray());
        body.write(cut, 0, cut.length - 2);
        final ProtoBodyParser.Result result = parser.parse(body.toByteArray(), "application/connect+proto", null);
        assertFalse(result.complete());
        assertEquals(1, result.tree().size());
    }

    @Test
    void decodesFramesCompressedByConnect() throws Exception {
        final ByteArrayOutputStream gzipped = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(gzipped)) {
            gz.write(message(1, text("packed")).toByteArray());
        }
        final ProtoBodyParser.Result result = parser.parse(frame(1, gzipped.toByteArray()), "application/connect+proto", "gzip");
        assertEquals("packed", result.tree().get(0).get("f1").textValue());
    }

    @Test
    void aCompressedFrameNeedsItsEncoding() {
        final ParseException e = assertThrows(ParseException.class,
            () -> parser.parse(frame(1, new byte[] {1, 2, 3}), "application/connect+proto", null));
        assertEquals("proto:compressed", e.code());
    }
}
