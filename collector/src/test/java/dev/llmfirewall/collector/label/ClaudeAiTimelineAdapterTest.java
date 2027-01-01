package dev.llmfirewall.collector.label;

import static org.junit.jupiter.api.Assertions.assertEquals;

import dev.llmfirewall.collector.label.adapters.ClaudeAiTimelineAdapter;
import dev.llmfirewall.collector.parse.JsonBodyParser;
import dev.llmfirewall.collector.parse.ParseException;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParsedPart;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ClaudeAiTimelineAdapterTest {

    private static final JsonBodyParser JSON = new JsonBodyParser(100, 1 << 20);

    private final ClaudeAiTimelineAdapter adapter = new ClaudeAiTimelineAdapter();

    /** Frames as the protobuf decoder gives them; JSON quotes are written as single quotes. */
    private static ParsedBody frames(String json) throws ParseException {
        return new ParsedBody(List.of(new ParsedPart(ParsedPart.Kind.JSON, "resp", "text/event-stream",
            JSON.parse(json.replace('\'', '"').getBytes(StandardCharsets.UTF_8)), null, null)), List.of(), false);
    }

    private static Segment seg(Source source, String text, String location) {
        return new Segment(source, Direction.INBOUND, text, location);
    }

    @Test
    void labelsTheLastCopyOfEachBlockByItsMessageRole() throws ParseException {
        final LabelResult result = adapter.labelResponse(frames("["
            + "{'f1':{'f1':{'f4':{'f1':'m-user','f4':1},"
            + "'f5':{'f1':'b-user','f2':'m-user','f10':{'f1':2},'f9':'hello'}}}},"
            + "{'f1':{'f1':{'f5':{'f1':'b-text','f2':'m-model','f10':{'f1':2},'f9':'Tea'}}}},"
            + "{'f1':{'f2':{'f1':'b-text','f2':' came'}}},"
            + "{'f1':{'f1':{'f4':{'f1':'m-model','f4':1},"
            + "'f5':{'f1':'b-text','f2':'m-model','f10':{'f1':2},'f9':'Tea came'}}}}]"));
        assertEquals(List.of(
            seg(Source.UNKNOWN, "m-user", "resp:$[0].f1.f1.f4.f1"),
            seg(Source.UNKNOWN, "b-user", "resp:$[0].f1.f1.f5.f1"),
            seg(Source.UNKNOWN, "m-user", "resp:$[0].f1.f1.f5.f2"),
            seg(Source.USER_TYPED, "hello", "resp:$[0].f1.f1.f5.f9"),
            seg(Source.UNKNOWN, "b-text", "resp:$[1].f1.f1.f5.f1"),
            seg(Source.UNKNOWN, "m-model", "resp:$[1].f1.f1.f5.f2"),
            seg(Source.UNKNOWN, "Tea", "resp:$[1].f1.f1.f5.f9"),
            seg(Source.UNKNOWN, "b-text", "resp:$[2].f1.f2.f1"),
            seg(Source.UNKNOWN, " came", "resp:$[2].f1.f2.f2"),
            seg(Source.UNKNOWN, "m-model", "resp:$[3].f1.f1.f4.f1"),
            seg(Source.UNKNOWN, "b-text", "resp:$[3].f1.f1.f5.f1"),
            seg(Source.UNKNOWN, "m-model", "resp:$[3].f1.f1.f5.f2"),
            seg(Source.MODEL_OUTPUT, "Tea came", "resp:$[3].f1.f1.f5.f9")), result.segments(),
            "a finished reply has the same status as a typed message; the streamed chunk marks it");
        assertEquals(Set.of(), result.unknownFieldPaths());
    }

    @Test
    void eachSignOfGenerationMarksTheAssistant() throws ParseException {
        for (String sign : List.of(
                "{'f1':{'f1':{'f4':{'f1':'m','f5':'model-name'}}}}",
                "{'f1':{'f1':{'f5':{'f1':'t','f2':'m','f10':{'f1':1},'f12':{'f1':'pondering'}}}}}",
                "{'f1':{'f1':{'f5':{'f1':'x','f2':'m','f10':{'f1':2},'f9':'other','f24':3}}}}",
                "{'f1':{'f2':{'f1':'b','f2':'chunk'}}}")) {
            final LabelResult result = adapter.labelResponse(frames(
                "[" + sign + ",{'f1':{'f1':{'f5':{'f1':'b','f2':'m','f10':{'f1':2},'f9':'reply'}}}}]"));
            assertEquals(List.of(Source.MODEL_OUTPUT), result.segments().stream()
                .filter(s -> s.text().equals("reply")).map(Segment::source).toList(), sign);
        }
    }

    @Test
    void labelsAServerToolsInputAndResultsAndTheCitations() throws ParseException {
        final LabelResult result = adapter.labelResponse(frames("["
            + "{'f1':{'f1':{'f5':{'f1':'s','f2':'m','f40':'WebSearch','f16':'rust rel'}}}},"
            + "{'f1':{'f1':{'f5':[{'f1':'s','f2':'m','f40':'WebSearch','f15':'Web search','f16':'rust release',"
            + "'f13':{'f4':{'f1':[{'f1':'Rust 2.0','f3':'https://r.example/a'},{'f1':'Notes'}],'f2':2}}},"
            + "{'f1':'t','f2':'m','f10':{'f1':2},'f9':'Rust 2.0 is out.','f24':1,"
            + "'f11':{'f2':'Rust 2.0','f6':{'f3':'https://r.example/a'}}}]}}}]"));
        assertEquals(List.of(
            seg(Source.MODEL_OUTPUT, "rust release", "resp:$[1].f1.f1.f5[0].f16"),
            seg(Source.SERVER_TOOL_RESULT, "Rust 2.0", "resp:$[1].f1.f1.f5[0].f13.f4.f1[0].f1"),
            seg(Source.SERVER_TOOL_RESULT, "https://r.example/a", "resp:$[1].f1.f1.f5[0].f13.f4.f1[0].f3"),
            seg(Source.SERVER_TOOL_RESULT, "Notes", "resp:$[1].f1.f1.f5[0].f13.f4.f1[1].f1"),
            seg(Source.MODEL_OUTPUT, "Rust 2.0 is out.", "resp:$[1].f1.f1.f5[1].f9"),
            seg(Source.SERVER_TOOL_RESULT, "Rust 2.0", "resp:$[1].f1.f1.f5[1].f11.f2"),
            seg(Source.SERVER_TOOL_RESULT, "https://r.example/a", "resp:$[1].f1.f1.f5[1].f11.f6.f3")),
            result.segments().stream().filter(s -> s.source() != Source.UNKNOWN).toList(),
            "the earlier copy of the tool block, its name and its label stay UNKNOWN");
        assertEquals(Set.of(), result.unknownFieldPaths());
    }

    @Test
    void blocksWithoutAMessageOrOfAnotherKindAreUnknownAndReported() throws ParseException {
        final LabelResult result = adapter.labelResponse(frames("[{'f1':{'f1':{'f5':[{'f1':'b','f10':{'f1':2},'f9':'orphan'},"
            + "{'f1':'c','f2':'m','f10':{'f1':7},'f9':'new'},{'f1':'d','f2':'m','f16':'no tool name'}]}}}]"));
        assertEquals(List.of(Source.UNKNOWN, Source.UNKNOWN, Source.UNKNOWN), result.segments().stream()
            .filter(s -> s.location().endsWith(".f9") || s.location().endsWith(".f16")).map(Segment::source).toList());
        assertEquals(Set.of("resp:$[].f1.f1.f5(unlinked)", "resp:$[].f1.f1.f5(kind 7)", "resp:$[].f1.f1.f5(kind 0)"),
                     result.unknownFieldPaths());
    }

    @Test
    void aBodyThatIsNotAStreamIsUnknownAndReported() {
        final ParsedBody text = new ParsedBody(List.of(new ParsedPart(ParsedPart.Kind.TEXT, "resp", "text/plain", null,
                                                                      "plain", null)), List.of(), false);
        final LabelResult result = adapter.labelResponse(text);
        assertEquals(List.of(seg(Source.UNKNOWN, "plain", "resp:text")), result.segments());
        assertEquals(Set.of("resp:text"), result.unknownFieldPaths());
    }

    @Test
    void theRequestIsUnknownInFull() throws ParseException {
        final ParsedBody request = new ParsedBody(List.of(new ParsedPart(ParsedPart.Kind.JSON, "req", "application/proto",
            JSON.parse("[{\"f1\":\"conv\"}]".getBytes(StandardCharsets.UTF_8)), null, null)), List.of(), false);
        final LabelResult result = adapter.labelRequest(request);
        assertEquals(List.of(new Segment(Source.UNKNOWN, Direction.OUTBOUND, "conv", "req:$[0].f1")), result.segments());
        assertEquals(Set.of(), result.unknownFieldPaths());
    }
}
