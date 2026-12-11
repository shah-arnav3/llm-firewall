package dev.llmfirewall.collector.label;

import static org.junit.jupiter.api.Assertions.assertEquals;

import dev.llmfirewall.collector.label.adapters.ClaudeAiSendAdapter;
import dev.llmfirewall.collector.parse.JsonBodyParser;
import dev.llmfirewall.collector.parse.ParseException;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParsedPart;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ClaudeAiSendAdapterTest {

    private static final JsonBodyParser JSON = new JsonBodyParser(100, 1 << 20);

    private final ClaudeAiSendAdapter adapter = new ClaudeAiSendAdapter();

    /** A body as the protobuf decoder gives it; JSON quotes are written as single quotes. */
    private static ParsedBody body(String location, String json) throws ParseException {
        return new ParsedBody(List.of(new ParsedPart(ParsedPart.Kind.JSON, location, "application/proto",
            JSON.parse(json.replace('\'', '"').getBytes(StandardCharsets.UTF_8)), null, null)), List.of(), false);
    }

    private static Segment out(Source source, String text, String location) {
        return new Segment(source, Direction.OUTBOUND, text, location);
    }

    @Test
    void labelsThePromptAndInlineAttachments() throws ParseException {
        final LabelResult one = adapter.labelRequest(body("req", "{'f2':{'f1':'conv','f3':'hi','f15':{'f1':'a.txt','f4':'file text'}}}"));
        assertEquals(List.of(out(Source.UNKNOWN, "conv", "req:$.f2.f1"),
                             out(Source.USER_TYPED, "hi", "req:$.f2.f3"),
                             out(Source.UNKNOWN, "a.txt", "req:$.f2.f15.f1"),
                             out(Source.ATTACHMENT, "file text", "req:$.f2.f15.f4")), one.segments());
        assertEquals(Set.of(), one.unknownFieldPaths());
        final LabelResult two = adapter.labelRequest(body("req", "{'f2':{'f15':[{'f4':'first'},{'f4':'second'}]}}"));
        assertEquals(List.of(out(Source.ATTACHMENT, "first", "req:$.f2.f15[0].f4"),
                             out(Source.ATTACHMENT, "second", "req:$.f2.f15[1].f4")), two.segments());
    }

    @Test
    void otherActionsAndTheReplyAreUnknown() throws ParseException {
        assertEquals(List.of(out(Source.UNKNOWN, "x", "req:$.f15.f1.f3")),
                     adapter.labelRequest(body("req", "{'f15':{'f1':{'f3':'x'}}}")).segments());
        assertEquals(List.of(new Segment(Source.UNKNOWN, Direction.INBOUND, "ok", "resp:$.f1")),
                     adapter.labelResponse(body("resp", "{'f1':'ok'}")).segments());
    }
}
