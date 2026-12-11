package dev.llmfirewall.collector.label.adapters;

import dev.llmfirewall.collector.label.Direction;
import dev.llmfirewall.collector.label.LabelResult;
import dev.llmfirewall.collector.label.Segment;
import dev.llmfirewall.collector.label.Source;
import dev.llmfirewall.collector.parse.ParsedBody;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The claude.ai app's send, {@code ConversationService/PerformAction} (mapping v1, from
 * the 2026-12-11 live runs). Its request is protobuf, decoded without a schema, so fields
 * are numbered:
 * <pre>
 *  req  $.f2.f3          the typed message               USER_TYPED
 *  req  $.f2.f15[].f4    an attached file's text, inline  ATTACHMENT
 * </pre>
 * Every other string, and the reply, is UNKNOWN and not reported: the schema survey
 * records this method's shape. Stateless and thread-safe.
 */
public final class ClaudeAiSendAdapter {

    public static final String ID = "claude-ai.send";
    public static final int VERSION = 1;

    private static final String PROMPT = "req:$.f2.f3";
    private static final Pattern ATTACHMENT = Pattern.compile("req:\\$\\.f2\\.f15(\\[[0-9]+\\])?\\.f4");

    private final FallbackAdapter fallback = new FallbackAdapter();

    public LabelResult labelRequest(ParsedBody body) {
        final List<Segment> segments = new ArrayList<>();
        for (Segment s : fallback.segments(body, Direction.OUTBOUND)) {
            final Source source = s.location().equals(PROMPT) ? Source.USER_TYPED
                : ATTACHMENT.matcher(s.location()).matches() ? Source.ATTACHMENT : Source.UNKNOWN;
            segments.add(new Segment(source, s.direction(), s.text(), s.location()));
        }
        return new LabelResult(List.copyOf(segments), Set.of(), attributes());
    }

    public LabelResult labelResponse(ParsedBody body) {
        return new LabelResult(fallback.segments(body, Direction.INBOUND), Set.of(), attributes());
    }

    private static LabelResult.Attributes attributes() {
        return new LabelResult.Attributes(Optional.empty(), false);
    }
}
