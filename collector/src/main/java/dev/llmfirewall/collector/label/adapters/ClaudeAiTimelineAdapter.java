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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The claude.ai app's conversation stream, {@code ConversationService/StreamTimeline}
 * (mapping v1, from the 2026-12-11 live runs). Its reply is a Connect stream of protobuf
 * frames, decoded without a schema, so fields are numbered:
 * <pre>
 *  $[].f1.f1.f4        message entries: f1 message id, f4 role (1 user, 2 assistant)
 *  $[].f1.f1.f5        content blocks:  f2 message id, f10.f1 kind (1 thinking, 2 text)
 *       .f9              text of a text block                         the message's role
 *       .f12[].f1        summaries of a thinking block                the message's role
 *  $[].f1.f2.f2        a streamed chunk of a block's text             UNKNOWN (copied below)
 * </pre>
 * A role becomes USER_TYPED or MODEL_OUTPUT. Blocks are sent again as they grow, so only
 * each block's last copy in the reply is labeled; earlier copies and the streamed chunks
 * hold the same text and stay UNKNOWN, which no inbound detector reads, so the text is
 * scanned once and whole. A block whose message has no role in this reply is UNKNOWN,
 * reported as {@code resp:$[].f1.f1.f5(unlinked)}. Every other string is UNKNOWN and not
 * reported: the schema survey records these frames' shape. The request, which only
 * subscribes to the conversation, is UNKNOWN in full. Stateless and thread-safe.
 */
public final class ClaudeAiTimelineAdapter {

    public static final String ID = "claude-ai.timeline";
    public static final int VERSION = 1;

    static final String UNLINKED = "resp:$[].f1.f1.f5(unlinked)";

    private static final int ROLE_USER = 1;
    private static final int ROLE_ASSISTANT = 2;
    private static final int KIND_THINKING = 1;
    private static final int KIND_TEXT = 2;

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

    /** The source of each block text location that is a block's last copy and linked to a role. */
    private static Map<String, Source> blockLabels(JsonNode frames, String root, TreeSet<String> unknown) {
        final Map<String, Integer> roles = new HashMap<>();
        for (JsonNode frame : frames) {
            for (Entry message : entries(frame.path("f1").path("f1").path("f4"), "")) {
                if (message.node().path("f1").isTextual() && message.node().path("f4").isIntegralNumber()) {
                    roles.put(message.node().path("f1").textValue(), message.node().path("f4").intValue());
                }
            }
        }
        final Map<String, Map<String, Source>> lastCopy = new HashMap<>();
        for (int i = 0; i < frames.size(); i++) {
            final String blocksPath = root + "[" + i + "].f1.f1.f5";
            for (Entry block : entries(frames.get(i).path("f1").path("f1").path("f5"), blocksPath)) {
                final JsonNode node = block.node();
                final int kind = node.path("f10").path("f1").asInt(0);
                if (kind != KIND_TEXT && kind != KIND_THINKING) {
                    continue;
                }
                final Integer role = roles.get(node.path("f2").asText(""));
                final Source source = role == null ? Source.UNKNOWN
                    : role == ROLE_USER ? Source.USER_TYPED
                    : role == ROLE_ASSISTANT ? Source.MODEL_OUTPUT : Source.UNKNOWN;
                if (source == Source.UNKNOWN) {
                    unknown.add(UNLINKED);
                }
                final Map<String, Source> texts = new HashMap<>();
                if (kind == KIND_TEXT) {
                    texts.put(block.path() + ".f9", source);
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
