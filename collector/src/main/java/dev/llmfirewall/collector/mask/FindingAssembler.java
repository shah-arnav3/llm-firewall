package dev.llmfirewall.collector.mask;

import dev.llmfirewall.collector.detect.Detection;
import dev.llmfirewall.collector.detect.Finding;
import dev.llmfirewall.collector.event.Event;
import dev.llmfirewall.collector.event.EventType;
import dev.llmfirewall.collector.label.Direction;
import dev.llmfirewall.collector.label.Segment;
import java.time.Clock;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The Mask stage. It turns in-memory Detections into persistable Findings, and is the
 * only place where that happens.
 * <ul>
 *   <li>PII: maskedPreview = {@link PiiMasker#preview} of the matched value;</li>
 *   <li>INJECTION: excerpt = {@link ExcerptBuilder#excerpt}, contentSha256 =
 *       {@link ContentHasher} over the whole segment text;</li>
 *   <li>EXFIL: maskedPreview = {@link LinkMasker#preview} of the link.</li>
 * </ul>
 * A finding attaches to an event of its exchange: an OUTBOUND detection to the
 * MESSAGE_SENT or FILE_UPLOADED event, an INBOUND one to REPLY_RECEIVED, and otherwise
 * to the first event. Thread-safe.
 */
public final class FindingAssembler {

    private final PiiMasker masker;
    private final ExcerptBuilder excerpts;
    private final LinkMasker links;
    private final ContentHasher hasher;
    private final Clock clock;

    public FindingAssembler(PiiMasker masker, ExcerptBuilder excerpts, LinkMasker links, ContentHasher hasher, Clock clock) {
        this.masker = masker;
        this.excerpts = excerpts;
        this.links = links;
        this.hasher = hasher;
        this.clock = clock;
    }

    /**
     * @param detections the exchange's detections
     * @param events     the exchange's events
     * @return one finding per detection, in the same order
     * @throws IllegalArgumentException if there are detections but no events
     */
    public List<Finding> assemble(List<Detection> detections, List<Event> events) {
        if (detections.isEmpty()) {
            return List.of();
        }
        if (events.isEmpty()) {
            throw new IllegalArgumentException("detections need an event to attach to");
        }
        // Segments can be megabytes; hash each once however many injections it holds.
        final Map<Segment, String> hashes = new IdentityHashMap<>();
        final List<Finding> out = new ArrayList<>(detections.size());
        for (Detection d : detections) {
            final String text = d.segment().text();
            String preview = null;
            String excerpt = null;
            String sha256 = null;
            switch (d.category()) {
                case PII -> preview = masker.preview(text.subSequence(d.start(), d.end()), d.subtype());
                case INJECTION -> {
                    excerpt = excerpts.excerpt(d);
                    sha256 = hashes.computeIfAbsent(d.segment(), s -> hasher.sha256Hex(s.text()));
                }
                case EXFIL -> preview = links.preview(text.substring(d.start(), d.end()));
            }
            out.add(new Finding(UUID.randomUUID(), eventFor(d, events).id(), d.category(), d.detector(), d.detectorVersion(),
                                d.subtype(), d.segment().source(), d.segment().location() + "@" + d.start() + "-" + d.end(),
                                d.score(), preview, excerpt, sha256, clock.instant()));
        }
        return List.copyOf(out);
    }

    private static Event eventFor(Detection d, List<Event> events) {
        for (Event e : events) {
            final boolean match = d.segment().direction() == Direction.OUTBOUND
                                  ? e.type() == EventType.MESSAGE_SENT || e.type() == EventType.FILE_UPLOADED
                                  : e.type() == EventType.REPLY_RECEIVED;
            if (match) {
                return e;
            }
        }
        return events.get(0);
    }
}
