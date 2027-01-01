package dev.llmfirewall.collector.label.adapters;

import com.fasterxml.jackson.databind.JsonNode;
import dev.llmfirewall.collector.label.Direction;
import dev.llmfirewall.collector.label.LabelResult;
import dev.llmfirewall.collector.label.Segment;
import dev.llmfirewall.collector.label.Source;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParsedPart;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The claude.ai app's conversation stream, {@code ConversationService/StreamTimeline}
 * (mapping v3, from the 2026-12-11, 2026-12-28 and 2027-01-01 live runs). Its reply is a
 * Connect stream of protobuf frames, decoded without a schema, so fields are numbered:
 * <pre>
 *  $[].f1.f1.f4        message entries: f1 message id, f5 model (assistant only)
 *  $[].f1.f1.f5        content blocks:  f1 block id, f2 message id, f10.f1 kind
 *                        (1 thinking, 2 text, absent for a server tool such as web
 *                        search, which has its name in f40), f24 generation state
 *                        (assistant only)
 *       .f9              text of a text block                         the message's role
 *       .f11             a text block's citations: titles, URLs       SERVER_TOOL_RESULT
 *       .f12[].f1        summaries of a thinking block                the message's role
 *       .f13             a tool's results: titles, site names, URLs   SERVER_TOOL_RESULT
 *       .f16             a tool's input: a search query or URL        MODEL_OUTPUT
 *  $[].f1.f2           a streamed chunk: f1 block id, f2 text,        UNKNOWN (copied above)
 *                        f4 a citation
 * </pre>
 * Search results carry no page text, so titles are the only text a result page chooses.
 * No field names the role, so a message is the assistant's if this reply shows any sign
 * of generation for it: a model on its entry, a thinking block, a text block with a
 * generation state, or a streamed chunk of one of its blocks. Each sign was present for
 * every reply and absent for every typed message in the live runs; other messages are the
 * user's. The roles become MODEL_OUTPUT and USER_TYPED. Blocks are sent again as they
 * grow, so only each block's last copy in the reply is labeled; earlier copies and the
 * streamed chunks hold the same text and stay UNKNOWN, which no inbound detector reads,
 * so the text is scanned once and whole. A block without a message id is UNKNOWN,
 * reported as {@code resp:$[].f1.f1.f5(unlinked)}, and a block of another kind, or
 * without a kind or tool name, is UNKNOWN, reported as
 * {@code resp:$[].f1.f1.f5(kind <n>)}. Every other string is UNKNOWN and not reported:
 * the schema survey records these frames' shape. The request, which only subscribes to
 * the conversation, is UNKNOWN in full. Stateless and thread-safe.
 */
public final class ClaudeAiTimelineAdapter {

    public static final String ID = "claude-ai.timeline";
    public static final int VERSION = 3;

    static final String UNLINKED = "resp:$[].f1.f1.f5(unlinked)";

    private static final int KIND_THINKING = 1;
    private static final int KIND_TEXT = 2;
    /** The kind of a server tool's block, which has no kind field. */
    private static final int KIND_TOOL = 0;

    private final FallbackAdapter fallback = new FallbackAdapter();

    public LabelResult labelRequest(ParsedBody body) {
        return new LabelResult(fallback.segments(body, Direction.OUTBOUND), Set.of(), attributes());
    }

    public LabelResult labelResponse(ParsedBody body) {
        final List<Segment> segments = new ArrayList<>();
        final TreeSet<String> unknown = new TreeSet<>();
        for (ParsedPart part : body.parts()) {
            final List<Segment> found = fallback.segments(new ParsedBody(List.of(part), List.of(), false), Direction.INBOUND);
            if (part.kind() != ParsedPart.Kind.JSON || !part.json().isArray()) {
                segments.addAll(found);
                if (part.kind() != ParsedPart.Kind.BINARY_SKIPPED) {  // A skipped body has no text and is counted already.
                    unknown.add(part.location() + ":" + part.kind().name().toLowerCase());
                }
                continue;
            }
            final Map<String, Source> labels = blockLabels(part.json(), part.location() + ":$", unknown);
            for (Segment s : found) {
                segments.add(new Segment(labels.getOrDefault(s.location(), Source.UNKNOWN), s.direction(), s.text(),
                                         s.location()));
            }
        }
        return new LabelResult(List.copyOf(segments), Set.copyOf(unknown), attributes());
    }

    /** The source of each block text location that is a block's last copy. */
    private static Map<String, Source> blockLabels(JsonNode frames, String root, TreeSet<String> unknown) {
        final Set<String> assistant = assistantMessages(frames);
        final Map<String, Map<String, Source>> lastCopy = new HashMap<>();
        for (int i = 0; i < frames.size(); i++) {
            final String blocksPath = root + "[" + i + "].f1.f1.f5";
            for (Entry block : entries(frames.get(i).path("f1").path("f1").path("f5"), blocksPath)) {
                final JsonNode node = block.node();
                final int kind = node.path("f10").path("f1").asInt(0);
                final boolean tool = kind == KIND_TOOL && node.path("f40").isTextual();
                if (kind != KIND_TEXT && kind != KIND_THINKING && !tool) {
                    unknown.add("resp:$[].f1.f1.f5(kind " + kind + ")");
                    continue;
                }
                final String message = node.path("f2").asText("");
                if (message.isEmpty()) {
                    unknown.add(UNLINKED);
                    continue;
                }
                final Source source = assistant.contains(message) ? Source.MODEL_OUTPUT : Source.USER_TYPED;
                final Map<String, Source> texts = new HashMap<>();
                if (tool) {
                    texts.put(block.path() + ".f16", Source.MODEL_OUTPUT);
                    labelAll(node.path("f13"), block.path() + ".f13", Source.SERVER_TOOL_RESULT, texts);
                } else if (kind == KIND_TEXT) {
                    texts.put(block.path() + ".f9", source);
                    labelAll(node.path("f11"), block.path() + ".f11", Source.SERVER_TOOL_RESULT, texts);
                } else {
                    for (Entry summary : entries(node.path("f12"), block.path() + ".f12")) {
                        texts.put(summary.path() + ".f1", source);
                    }
                }
                lastCopy.put(node.path("f1").asText(block.path()), texts);
            }
        }
        final Map<String, Source> labels = new HashMap<>();
        lastCopy.values().forEach(labels::putAll);
        return labels;
    }

    /** Labels every string under {@code node}, whose location is {@code path}. */
    private static void labelAll(JsonNode node, String path, Source source, Map<String, Source> texts) {
        final List<Segment> strings = new ArrayList<>();
        FallbackAdapter.json(node, path, Direction.INBOUND, strings);
        strings.forEach(s -> texts.put(s.location(), source));
    }

    /** The ids of messages this reply shows being generated. */
    private static Set<String> assistantMessages(JsonNode frames) {
        final Set<String> streamedBlocks = new HashSet<>();
        final Set<String> out = new HashSet<>();
        for (JsonNode frame : frames) {
            streamedBlocks.add(frame.path("f1").path("f2").path("f1").asText(""));
            for (Entry message : entries(frame.path("f1").path("f1").path("f4"), "")) {
                if (message.node().path("f5").isTextual()) {
                    out.add(message.node().path("f1").asText(""));
                }
            }
        }
        streamedBlocks.remove("");
        for (JsonNode frame : frames) {
            for (Entry block : entries(frame.path("f1").path("f1").path("f5"), "")) {
                final JsonNode node = block.node();
                if (node.path("f10").path("f1").asInt(0) == KIND_THINKING || node.has("f24")
                    || streamedBlocks.contains(node.path("f1").asText(""))) {
                    out.add(node.path("f2").asText(""));
                }
            }
        }
        out.remove("");
        return out;
    }

    private record Entry(JsonNode node, String path) {}

    /** A repeated protobuf field: an array when it occurred more than once, else one object. */
    private static List<Entry> entries(JsonNode field, String path) {
        final List<Entry> out = new ArrayList<>();
        if (field.isArray()) {
            for (int i = 0; i < field.size(); i++) {
                out.add(new Entry(field.get(i), path + "[" + i + "]"));
            }
        } else if (field.isObject()) {
            out.add(new Entry(field, path));
        }
        return out;
    }

    private static LabelResult.Attributes attributes() {
        return new LabelResult.Attributes(Optional.empty(), false);
    }
}
