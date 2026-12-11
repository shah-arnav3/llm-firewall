package dev.llmfirewall.collector.event;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.llmfirewall.collector.label.Direction;
import dev.llmfirewall.collector.label.EndpointRouter;
import dev.llmfirewall.collector.label.LabelResult;
import dev.llmfirewall.collector.label.LabeledExchange;
import dev.llmfirewall.collector.label.Segment;
import dev.llmfirewall.collector.label.Source;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParsedPart;
import dev.llmfirewall.proto.v1.Body;
import dev.llmfirewall.proto.v1.Capture;
import dev.llmfirewall.proto.v1.ClientInfo;
import dev.llmfirewall.proto.v1.HttpExchange;
import dev.llmfirewall.proto.v1.HttpRequest;
import dev.llmfirewall.proto.v1.HttpResponse;
import dev.llmfirewall.proto.v1.Timings;
import dev.llmfirewall.proto.v1.TunnelSummary;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class EventClassifierTest {

    private static final String ORG = "02812373-138d-4a58-874b-33e46fa50871";
    private static final String CONV = "f85e431c-3b8b-4dc7-aaa0-6ec211804df8";

    private final EventClassifier classifier = new EventClassifier();
    private final EndpointRouter router = new EndpointRouter();

    private static Capture capture(HttpExchange.Builder http) {
        return Capture.newBuilder().setCaptureId(7).setConnectionId(3).setExchangeIndex(2)
            .setClient(ClientInfo.newBuilder().setPath(dev.llmfirewall.proto.v1.ClientPath.CLIENT_PATH_UI))
            .setTimings(Timings.newBuilder().setStartUnixUs(1_700_000_000_123_456L))
            .setHttp(http).build();
    }

    private static HttpExchange.Builder exchange(String method, String target, long requestBytes, HttpResponse.Builder response) {
        final HttpExchange.Builder out = HttpExchange.newBuilder()
            .setRequest(HttpRequest.newBuilder().setMethod(method).setTarget(target)
                            .setBody(Body.newBuilder().setTotalBytes(requestBytes).setTruncated(true)));
        return response == null ? out : out.setResponse(response);
    }

    private LabeledExchange labeled(String host, String method, String target, Optional<String> model) {
        return new LabeledExchange(router.route(host, method, target), "test@1",
                                   new LabelResult(List.of(), Set.of(), new LabelResult.Attributes(model, false)));
    }

    private static List<EventType> types(List<Event> events) {
        return events.stream().map(Event::type).toList();
    }

    @Test
    void completionYieldsMessageSentAndReplyReceivedWithSharedMetadata() {
        final String target = "/api/organizations/" + ORG + "/chat_conversations/" + CONV + "/completion";
        final List<Event> events = classifier.classify("proxy-1",
            capture(exchange("POST", target, 120, HttpResponse.newBuilder().setStatus(200)
                .setBody(Body.newBuilder().setTotalBytes(900)))),
            labeled("claude.ai", "POST", target, Optional.of("claude-opus-5-5")), ParsedBody.EMPTY);
        assertEquals(List.of(EventType.MESSAGE_SENT, EventType.REPLY_RECEIVED), types(events));
        for (Event e : events) {
            assertEquals(Instant.parse("2023-11-14T22:13:20.123456Z"), e.occurredAt());
            assertEquals(ClientPath.UI, e.clientPath());
            assertEquals("/api/organizations/{org}/chat_conversations/{conv}/completion", e.pathTemplate());
            assertEquals(Optional.of(ORG), e.orgId());
            assertEquals(Optional.of(CONV), e.conversationId());
            assertEquals(Optional.of("claude-opus-5-5"), e.model());
            assertEquals(200, e.status());
            assertEquals(120, e.requestBytes());
            assertEquals(900, e.responseBytes());
            assertTrue(e.requestTruncated());
            assertFalse(e.responseTruncated());
            assertEquals("test@1", e.adapterId());
            assertEquals(new Event.CaptureRef("proxy-1", 7, 3, 2), e.capture());
        }
        assertEquals(2, events.stream().map(Event::id).distinct().count());
    }

    @Test
    void aMessageWithoutAReplyBodyIsOnlySent() {
        for (HttpResponse.Builder response : Arrays.asList(null, HttpResponse.newBuilder().setStatus(500))) {
            final List<Event> events = classifier.classify("p", capture(exchange("POST", "/v1/messages", 10, response)),
                labeled("api.anthropic.com", "POST", "/v1/messages", Optional.empty()), ParsedBody.EMPTY);
            assertEquals(List.of(EventType.MESSAGE_SENT), types(events));
        }
    }

    @Test
    void theAppsSendAndStreamAreClassifiedByWhatTheyCarried() {
        final String rpc = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/";
        final List<List<EventType>> out = new java.util.ArrayList<>();
        for (Object[] c : new Object[][] {
                {"PerformAction", Source.USER_TYPED}, {"PerformAction", Source.ATTACHMENT}, {"PerformAction", Source.UNKNOWN},
                {"StreamTimeline", Source.MODEL_OUTPUT}, {"StreamTimeline", Source.USER_TYPED}}) {
            final Segment segment = new Segment((Source) c[1], Direction.OUTBOUND, "t", "req:$.f1");
            final LabeledExchange exchange = new LabeledExchange(router.route("claude.ai", "POST", rpc + c[0]), "test@1",
                new LabelResult(List.of(segment), Set.of(), new LabelResult.Attributes(Optional.empty(), false)));
            out.add(types(classifier.classify("p", capture(exchange("POST", rpc + c[0], 10, null)), exchange, ParsedBody.EMPTY)));
        }
        assertEquals(List.of(List.of(EventType.MESSAGE_SENT), List.of(EventType.MESSAGE_SENT), List.of(EventType.OTHER),
                             List.of(EventType.REPLY_RECEIVED), List.of(EventType.OTHER)), out);
    }

    @Test
    void uploadIsFileUploadedWithTypesAndSize() {
        final String target = "/api/organizations/" + ORG + "/conversations/" + CONV + "/wiggle/upload-file";
        final ParsedBody request = new ParsedBody(List.of(
            new ParsedPart(ParsedPart.Kind.TEXT, "req:part[0]", "text/plain", null, "", null, null),
            new ParsedPart(ParsedPart.Kind.BINARY_SKIPPED, "req:part[1]", "application/pdf", null, null, null,
                           new ParsedPart.FileInfo("pdf", 4000))), List.of(), false);
        final Event event = classifier.classify("p", capture(exchange("POST", target, 4200, null)),
            labeled("claude.ai", "POST", target, Optional.empty()), request).get(0);
        assertEquals(EventType.FILE_UPLOADED, event.type());
        assertEquals(List.of("pdf"), event.fileTypes());
        assertEquals(4000, event.fileBytes());
        assertEquals(0, event.status());
    }

    @Test
    void otherEndpointsYieldOther() {
        final List<Event> events = classifier.classify("p", capture(exchange("GET", "/api/organizations/" + ORG + "/usage", 0, null)),
            labeled("claude.ai", "GET", "/api/organizations/" + ORG + "/usage", Optional.empty()), ParsedBody.EMPTY);
        assertEquals(List.of(EventType.OTHER), types(events));
        assertEquals("/api/organizations/{id}/usage", events.get(0).pathTemplate());
        assertEquals(Optional.empty(), events.get(0).orgId(), "ids of unrouted paths are not extracted");
    }

    @Test
    void rejectsACaptureThatIsNotHttp() {
        assertThrows(IllegalArgumentException.class, () -> classifier.classify("p",
            Capture.newBuilder().setTunnel(TunnelSummary.getDefaultInstance()).build(),
            labeled("claude.ai", "GET", "/", Optional.empty()), ParsedBody.EMPTY));
    }
}
