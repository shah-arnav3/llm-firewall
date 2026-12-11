package dev.llmfirewall.collector.label;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import dev.llmfirewall.collector.label.adapters.AnthropicMessagesAdapter;
import dev.llmfirewall.collector.label.adapters.ClaudeAiCompletionAdapter;
import dev.llmfirewall.collector.label.adapters.ClaudeAiSendAdapter;
import dev.llmfirewall.collector.label.adapters.ClaudeAiTimelineAdapter;
import dev.llmfirewall.collector.label.adapters.ClaudeAiTitleAdapter;
import dev.llmfirewall.collector.label.adapters.ClaudeAiUploadAdapter;
import dev.llmfirewall.collector.label.adapters.FallbackAdapter;
import dev.llmfirewall.collector.parse.ParsedBody;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The Label stage for one exchange: picks the adapter for its routed endpoint, labels the
 * request and the response, and records coverage.
 * <ul>
 *   <li>{@code messages_api}: {@link AnthropicMessagesAdapter}; {@code completion}:
 *       {@link ClaudeAiCompletionAdapter}; {@code title} and {@code generate_title}:
 *       {@link ClaudeAiTitleAdapter}; {@code upload}: {@link ClaudeAiUploadAdapter};
 *       {@code perform_action}: {@link ClaudeAiSendAdapter}; {@code stream_timeline}:
 *       {@link ClaudeAiTimelineAdapter}.</li>
 *   <li>{@code telemetry}: every string, as {@link FallbackAdapter} finds them, labeled
 *       TELEMETRY.</li>
 *   <li>An endpoint without an adapter, routed or not, is labeled by {@link FallbackAdapter},
 *       all UNKNOWN, and counted as UNKNOWN_ENDPOINT[{@code host method template}] when it
 *       carried any text.</li>
 *   <li>Each field outside the adapter's schema counts as SCHEMA_DRIFT[{@code adapter part:path}],
 *       for example {@code anthropic.messages@1 req:$.new_field}.</li>
 *   <li>An adapter that throws counts as ADAPTER_FAILURE[{@code adapter}], and the
 *       fallback labels the whole exchange instead, so its text is still scanned.</li>
 *   <li>A GET from a host that serves only the claude.ai app's own static files
 *       (assets-proxy.anthropic.com) is not labeled: it is Anthropic's code, not the
 *       user's data. It counts as STATIC_ASSETS_SKIPPED[{@code host}].</li>
 * </ul>
 * Thread-safe.
 */
public final class Labeler {

    static final String FALLBACK_ID = "fallback@1";
    static final String STATIC_ID = "static@1";
    static final String TELEMETRY_ID = "telemetry@1";

    /** Hosts that serve only the claude.ai app's own JavaScript, CSS and translations. */
    private static final Set<String> STATIC_HOSTS = Set.of("assets-proxy.anthropic.com");

    /** Labels one side of an exchange on a routed endpoint, given the endpoint's name. */
    interface Side {
        LabelResult label(String endpoint, ParsedBody body);
    }

    private final Side requests;
    private final Side responses;
    private final FallbackAdapter fallback = new FallbackAdapter();
    private final CoverageCounters coverage;

    public Labeler(AnthropicMessagesAdapter messages, CoverageCounters coverage) {
        this(coverage, requestSide(messages), responseSide(messages));
    }

    /** Tests only: labels routed endpoints with the given sides instead of the adapters. */
    Labeler(CoverageCounters coverage, Side requests, Side responses) {
        this.requests = requests;
        this.responses = responses;
        this.coverage = coverage;
    }

    public LabeledExchange label(EndpointKey endpoint, ParsedBody request, ParsedBody response) {
        if (endpoint.method().equals("GET") && STATIC_HOSTS.contains(endpoint.host())) {
            coverage.increment(CoverageMetric.STATIC_ASSETS_SKIPPED, endpoint.host());
            return new LabeledExchange(endpoint, STATIC_ID, new LabelResult(List.of(), Set.of(),
                new LabelResult.Attributes(Optional.empty(), false)));
        }
        final String adapterId = adapterId(endpoint);
        if (adapterId.equals(TELEMETRY_ID)) {
            final List<Segment> segments = new ArrayList<>();
            for (Segment s : fallback(endpoint, request, response).result().segments()) {
                segments.add(new Segment(Source.TELEMETRY, s.direction(), s.text(), s.location()));
            }
            return new LabeledExchange(endpoint, TELEMETRY_ID, new LabelResult(List.copyOf(segments), Set.of(),
                new LabelResult.Attributes(Optional.empty(), false)));
        }
        if (adapterId.equals(FALLBACK_ID)) {
            final LabeledExchange labeled = fallback(endpoint, request, response);
            if (!labeled.result().segments().isEmpty()) {
                coverage.increment(CoverageMetric.UNKNOWN_ENDPOINT,
                                   endpoint.host() + " " + endpoint.method() + " " + endpoint.pathTemplate());
            }
            return labeled;
        }
        final LabelResult req;
        final LabelResult resp;
        try {
            req = requests.label(endpoint.name(), request);
            resp = responses.label(endpoint.name(), response);
        } catch (RuntimeException e) {
            coverage.increment(CoverageMetric.ADAPTER_FAILURE, adapterId);
            return fallback(endpoint, request, response);
        }
        final TreeSet<String> unknown = new TreeSet<>();
        req.unknownFieldPaths().forEach(path -> unknown.add(side("req", path)));
        resp.unknownFieldPaths().forEach(path -> unknown.add(side("resp", path)));
        for (String path : unknown) {
            coverage.increment(CoverageMetric.SCHEMA_DRIFT, adapterId + " " + path);
        }
        final List<Segment> segments = new ArrayList<>(req.segments());
        segments.addAll(resp.segments());
        final Optional<String> model = req.attributes().model().isPresent() ? req.attributes().model()
                                                                             : resp.attributes().model();
        return new LabeledExchange(endpoint, adapterId, new LabelResult(List.copyOf(segments), Set.copyOf(unknown),
            new LabelResult.Attributes(model, req.attributes().hasToolResults())));
    }

    /** Adapters report JSON paths without their side; a non-JSON part's path already names its part. */
    private static String side(String part, String path) {
        return path.startsWith("$") || path.startsWith("sse:") ? part + ":" + path : path;
    }

    private static String adapterId(EndpointKey endpoint) {
        return switch (endpoint.known() ? endpoint.name() : "") {
            case "messages_api" -> AnthropicMessagesAdapter.ID + "@" + AnthropicMessagesAdapter.VERSION;
            case "completion" -> ClaudeAiCompletionAdapter.ID + "@" + ClaudeAiCompletionAdapter.VERSION;
            case "title", "generate_title" -> ClaudeAiTitleAdapter.ID + "@" + ClaudeAiTitleAdapter.VERSION;
            case "upload" -> ClaudeAiUploadAdapter.ID + "@" + ClaudeAiUploadAdapter.VERSION;
            case "perform_action" -> ClaudeAiSendAdapter.ID + "@" + ClaudeAiSendAdapter.VERSION;
            case "stream_timeline" -> ClaudeAiTimelineAdapter.ID + "@" + ClaudeAiTimelineAdapter.VERSION;
            case "telemetry" -> TELEMETRY_ID;
            default -> FALLBACK_ID;
        };
    }

    private static Side requestSide(AnthropicMessagesAdapter messages) {
        final ClaudeAiCompletionAdapter completion = new ClaudeAiCompletionAdapter(messages);
        final ClaudeAiTitleAdapter titles = new ClaudeAiTitleAdapter();
        final ClaudeAiUploadAdapter uploads = new ClaudeAiUploadAdapter();
        final ClaudeAiTimelineAdapter timeline = new ClaudeAiTimelineAdapter();
        final ClaudeAiSendAdapter sends = new ClaudeAiSendAdapter();
        return (endpoint, body) -> switch (endpoint) {
            case "messages_api" -> messages.labelRequest(body);
            case "perform_action" -> sends.labelRequest(body);
            case "completion" -> completion.labelRequest(body);
            case "upload" -> uploads.labelRequest(body);
            case "stream_timeline" -> timeline.labelRequest(body);
            default -> titles.labelRequest(endpoint, body);
        };
    }

    private static Side responseSide(AnthropicMessagesAdapter messages) {
        final ClaudeAiCompletionAdapter completion = new ClaudeAiCompletionAdapter(messages);
        final ClaudeAiTitleAdapter titles = new ClaudeAiTitleAdapter();
        final ClaudeAiUploadAdapter uploads = new ClaudeAiUploadAdapter();
        final ClaudeAiTimelineAdapter timeline = new ClaudeAiTimelineAdapter();
        final ClaudeAiSendAdapter sends = new ClaudeAiSendAdapter();
        return (endpoint, body) -> switch (endpoint) {
            case "messages_api" -> messages.labelResponse(body);
            case "perform_action" -> sends.labelResponse(body);
            case "completion" -> completion.labelResponse(body);
            case "upload" -> uploads.labelResponse(body);
            case "stream_timeline" -> timeline.labelResponse(body);
            default -> titles.labelResponse(endpoint, body);
        };
    }

    private LabeledExchange fallback(EndpointKey endpoint, ParsedBody request, ParsedBody response) {
        final List<Segment> segments = new ArrayList<>(fallback.segments(request, Direction.OUTBOUND));
        segments.addAll(fallback.segments(response, Direction.INBOUND));
        return new LabeledExchange(endpoint, FALLBACK_ID, new LabelResult(List.copyOf(segments), Set.of(),
            new LabelResult.Attributes(Optional.empty(), false)));
    }
}
