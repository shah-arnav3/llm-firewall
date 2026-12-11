package dev.llmfirewall.collector.event;

import dev.llmfirewall.collector.label.EndpointKey;
import dev.llmfirewall.collector.label.LabeledExchange;
import dev.llmfirewall.collector.label.Source;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParsedPart;
import dev.llmfirewall.proto.v1.Capture;
import dev.llmfirewall.proto.v1.HttpExchange;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The Classify stage for one HTTP exchange, by routed endpoint:
 * <ul>
 *   <li>{@code completion} and {@code messages_api}: MESSAGE_SENT, plus REPLY_RECEIVED if
 *       the response had a body;</li>
 *   <li>{@code upload}: FILE_UPLOADED, with the uploaded files' types and sizes;</li>
 *   <li>{@code perform_action}: MESSAGE_SENT if it carried typed text or an attachment,
 *       else OTHER: the app performs other conversation actions through it too;</li>
 *   <li>{@code stream_timeline}: REPLY_RECEIVED if it carried model output, else OTHER.
 *       The stream can resend earlier replies, for example when a conversation is opened
 *       again, and those count as received too;</li>
 *   <li>anything else: OTHER.</li>
 * </ul>
 * The events of one exchange share its metadata. Stateless and thread-safe.
 */
public final class EventClassifier {

    /**
     * @param capture an HTTP capture
     * @param request the parsed request body, for the uploaded files
     * @return the exchange's events, never empty
     * @throws IllegalArgumentException if {@code capture} is not an HTTP exchange
     */
    public List<Event> classify(String proxyInstanceId, Capture capture, LabeledExchange exchange, ParsedBody request) {
        if (!capture.hasHttp()) {
            throw new IllegalArgumentException("not an HTTP capture: " + capture.getPayloadCase());
        }
        final HttpExchange http = capture.getHttp();
        final EndpointKey endpoint = exchange.endpoint();
        final String name = endpoint.known() ? endpoint.name() : "";
        final List<EventType> types = new ArrayList<>();
        final List<String> fileTypes = new ArrayList<>();
        long fileBytes = 0;
        switch (name) {
            case "completion", "messages_api" -> {
                types.add(EventType.MESSAGE_SENT);
                if (http.hasResponse() && http.getResponse().getBody().getTotalBytes() > 0) {
                    types.add(EventType.REPLY_RECEIVED);
                }
            }
            case "upload" -> {
                types.add(EventType.FILE_UPLOADED);
                for (ParsedPart part : request.parts()) {
                    if (part.file() != null) {
                        fileTypes.add(part.file().fileType());
                        fileBytes += part.file().sizeBytes();
                    }
                }
            }
            case "perform_action" -> types.add(carries(exchange, Source.USER_TYPED, Source.ATTACHMENT)
                                               ? EventType.MESSAGE_SENT : EventType.OTHER);
            case "stream_timeline" -> types.add(carries(exchange, Source.MODEL_OUTPUT)
                                                ? EventType.REPLY_RECEIVED : EventType.OTHER);
            default -> types.add(EventType.OTHER);
        }
        final Instant occurredAt = Instant.EPOCH.plus(capture.getTimings().getStartUnixUs(), ChronoUnit.MICROS);
        final Event.CaptureRef ref = new Event.CaptureRef(proxyInstanceId, capture.getCaptureId(), capture.getConnectionId(),
                                                          capture.getExchangeIndex());
        final List<Event> out = new ArrayList<>();
        for (EventType type : types) {
            out.add(new Event(UUID.randomUUID(), occurredAt, type, clientPath(capture), endpoint.host(), endpoint.method(),
                              endpoint.pathTemplate(), Optional.ofNullable(endpoint.pathParams().get("org")),
                              Optional.ofNullable(endpoint.pathParams().get("conv")), exchange.result().attributes().model(),
                              http.hasResponse() ? http.getResponse().getStatus() : 0,
                              http.getRequest().getBody().getTotalBytes(), http.getResponse().getBody().getTotalBytes(),
                              http.getRequest().getBody().getTruncated(), http.getResponse().getBody().getTruncated(),
                              List.copyOf(fileTypes), fileBytes, exchange.adapterId(), ref));
        }
        return List.copyOf(out);
    }

    private static boolean carries(LabeledExchange exchange, Source... sources) {
        final Set<Source> wanted = Set.of(sources);
        return exchange.result().segments().stream().anyMatch(s -> wanted.contains(s.source()));
    }

    private static ClientPath clientPath(Capture capture) {
        return switch (capture.getClient().getPath()) {
            case CLIENT_PATH_UI -> ClientPath.UI;
            case CLIENT_PATH_CLAUDE_CODE -> ClientPath.CLAUDE_CODE;
            case CLIENT_PATH_VM -> ClientPath.VM;
            case CLIENT_PATH_UNKNOWN, UNRECOGNIZED -> ClientPath.UNKNOWN;
        };
    }
}
