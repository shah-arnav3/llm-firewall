package dev.llmfirewall.collector;

import dev.llmfirewall.collector.config.CollectorConfig;
import dev.llmfirewall.collector.coverage.CaptureGapTracker;
import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import dev.llmfirewall.collector.coverage.ProxyStatsRecorder;
import dev.llmfirewall.collector.detect.Detection;
import dev.llmfirewall.collector.detect.DetectionEngine;
import dev.llmfirewall.collector.detect.SegmentDeduplicator;
import dev.llmfirewall.collector.detect.exfil.ExfilLinkDetector;
import dev.llmfirewall.collector.detect.injection.HeuristicPhraseDetector;
import dev.llmfirewall.collector.detect.injection.HiddenContentDetector;
import dev.llmfirewall.collector.detect.pii.BuiltinPiiPatterns;
import dev.llmfirewall.collector.detect.pii.RegexPiiDetector;
import dev.llmfirewall.collector.event.Event;
import dev.llmfirewall.collector.event.EventClassifier;
import dev.llmfirewall.collector.ingest.CaptureReceiver;
import dev.llmfirewall.collector.ingest.FrameDecoder;
import dev.llmfirewall.collector.label.EndpointKey;
import dev.llmfirewall.collector.label.EndpointRouter;
import dev.llmfirewall.collector.label.LabeledExchange;
import dev.llmfirewall.collector.label.Labeler;
import dev.llmfirewall.collector.label.Segment;
import dev.llmfirewall.collector.label.adapters.AnthropicMessagesAdapter;
import dev.llmfirewall.collector.label.SchemaSurvey;
import dev.llmfirewall.collector.parse.ContentDecoder;
import dev.llmfirewall.collector.parse.JsonBodyParser;
import dev.llmfirewall.collector.parse.ParsedBody;
import dev.llmfirewall.collector.parse.ParserRegistry;
import dev.llmfirewall.collector.parse.SseReplyAssembler;
import dev.llmfirewall.collector.mask.ContentHasher;
import dev.llmfirewall.collector.mask.ExcerptBuilder;
import dev.llmfirewall.collector.mask.FindingAssembler;
import dev.llmfirewall.collector.mask.LinkMasker;
import dev.llmfirewall.collector.mask.PiiMasker;
import dev.llmfirewall.collector.parse.SseStreamParser;
import dev.llmfirewall.collector.store.RetentionJob;
import dev.llmfirewall.collector.store.SqliteStore;
import dev.llmfirewall.proto.v1.Capture;
import dev.llmfirewall.proto.v1.Header;
import dev.llmfirewall.proto.v1.HttpRequest;
import dev.llmfirewall.proto.v1.HttpResponse;
import dev.llmfirewall.proto.v1.ProxyStats;
import java.io.IOException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/**
 * The running collector, as far as it is built. The receiver thread reads the proxy's
 * frames and hands each capture to a {@link Pipeline}, whose worker threads, for each
 * HTTP exchange:
 * <ul>
 *   <li>parse the request and response bodies, counting parse failures and skipped
 *       media types;</li>
 *   <li>route the request, survey the bodies' JSON shape on routed endpoints, and label
 *       their text, counting unknown endpoints, schema drift, adapter failures and
 *       segments by source;</li>
 *   <li>run the built-in regex PII patterns, the injection phrase heuristics, the
 *       hidden-content checks and the exfil link detector over the segments, counting
 *       detections by category, subtype, source and endpoint name;</li>
 *   <li>store the exchange's events with their masked findings in SQLite.</li>
 * </ul>
 * It also records coverage (capture-id gaps and the proxy's own stats), logs and stores
 * it every {@code summaryInterval} and at close, and deletes stored data past the
 * retention period. Parsed bodies, segments and detections are dropped once stored. Log
 * lines hold counts, metric names, media types, failure codes, endpoint names, JSON key
 * paths with value types, detector subtypes and segment locations, and proxy instance
 * ids only, never capture content.
 */
public final class Collector implements AutoCloseable {

    /** Distinct dimensions kept per coverage metric between summaries. */
    static final int MAX_DIMENSIONS_PER_METRIC = 1000;
    // Fixed until the collector section of the config is loaded: the example config's values.
    static final int MAX_DECODED_BODY_BYTES = 64 << 20;
    static final int JSON_MAX_NESTING_DEPTH = 200;
    static final int JSON_MAX_STRING_LENGTH = 32 << 20;
    static final int DEDUP_CACHE_ENTRIES = 100_000;
    static final int MIN_ENCODED_BLOB_CHARS = 512;
    static final Set<String> EXFIL_ALLOWLISTED_DOMAINS = Set.of("claude.ai", "anthropic.com", "github.com", "wikipedia.org");
    static final int EXFIL_MIN_QUERY_CHARS = 16;
    /** The schema's limit on a stored excerpt. */
    static final int EXCERPT_MAX_CHARS = 200;
    static final int WORKER_THREADS = 2;
    static final int WORK_QUEUE_CAPACITY = 256;

    private static final System.Logger LOG = System.getLogger(Collector.class.getName());

    private final CoverageCounters coverage;
    private final CaptureReceiver receiver;
    private final ParserRegistry parsers;
    private final EndpointRouter router = new EndpointRouter();
    private final SchemaSurvey survey;
    private final Labeler labeler;
    private final DetectionEngine detection;
    private final EventClassifier classifier = new EventClassifier();
    private final FindingAssembler assembler;
    private final CollectorConfig.Store storeConfig;
    private final Clock clock;
    private SqliteStore store;
    private RetentionJob retention;
    private final Duration summaryInterval;
    private final Map<Capture.PayloadCase, Long> captures = new EnumMap<>(Capture.PayloadCase.class);
    private Pipeline<Received> pipeline;
    private ScheduledExecutorService scheduler;

    public Collector(CollectorConfig config, Clock clock, Duration summaryInterval) {
        this.coverage = new CoverageCounters(MAX_DIMENSIONS_PER_METRIC, clock);
        this.summaryInterval = summaryInterval;
        final ProxyStatsRecorder stats = new ProxyStatsRecorder(coverage);
        final JsonBodyParser json = new JsonBodyParser(JSON_MAX_NESTING_DEPTH, JSON_MAX_STRING_LENGTH);
        this.parsers = new ParserRegistry(new ContentDecoder(MAX_DECODED_BODY_BYTES), json, new SseStreamParser(), coverage);
        this.survey = new SchemaSurvey(json, coverage);
        this.labeler = new Labeler(new AnthropicMessagesAdapter(new SseReplyAssembler(json)), coverage);
        final RegexPiiDetector pii = new RegexPiiDetector(BuiltinPiiPatterns.select(BuiltinPiiPatterns.allNames()));
        this.detection = new DetectionEngine(
            List.of(pii),
            List.of(new HeuristicPhraseDetector(), new HiddenContentDetector(MIN_ENCODED_BLOB_CHARS)),
            List.of(new ExfilLinkDetector(EXFIL_ALLOWLISTED_DOMAINS, EXFIL_MIN_QUERY_CHARS)),
            new SegmentDeduplicator(DEDUP_CACHE_ENTRIES), coverage);
        final PiiMasker masker = new PiiMasker();
        this.assembler = new FindingAssembler(masker, new ExcerptBuilder(pii, masker, EXCERPT_MAX_CHARS), new LinkMasker(masker),
                                              new ContentHasher(), clock);
        this.storeConfig = config.store();
        this.clock = clock;
        this.receiver = new CaptureReceiver(config.ipc().socketDir(), config.ipc().socketName(),
                                            new FrameDecoder(config.ipc().maxFrameBytes()),
                                            new CaptureGapTracker(coverage), coverage, new CaptureReceiver.Sink() {
                                                @Override
                                                public void capture(String proxyInstanceId, Capture capture)
                                                    throws InterruptedException {
                                                    pipeline.submit(new Received(proxyInstanceId, capture));
                                                }

                                                @Override
                                                public void stats(ProxyStats proxyStats) {
                                                    stats.record(proxyStats);
                                                }
                                            });
    }

    private record Received(String proxyInstanceId, Capture capture) {}

    /**
     * Opens the store, starts retention and the workers, binds the socket and starts receiving.
     *
     * @throws IOException  as {@link SqliteStore#open} or {@link CaptureReceiver#start()} does
     * @throws SQLException as {@link SqliteStore#open} does
     */
    public void start() throws IOException, SQLException {
        store = SqliteStore.open(storeConfig.databasePath());
        retention = new RetentionJob(store, storeConfig.retentionDays(), clock);
        retention.start();
        pipeline = new Pipeline<>(WORKER_THREADS, WORK_QUEUE_CAPACITY, this::handle, coverage);
        receiver.start();
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("summary").unstarted(r));
        scheduler.scheduleAtFixedRate(this::logSummary, summaryInterval.toMillis(), summaryInterval.toMillis(),
                                      TimeUnit.MILLISECONDS);
    }

    /** Captures processed so far, whether or not processing succeeded, by payload kind. */
    public synchronized Map<Capture.PayloadCase, Long> captureCounts() {
        return Map.copyOf(captures);
    }

    /**
     * Logs and resets the coverage counted since the last summary, with the capture totals,
     * and adds it to the stored daily counters.
     */
    public List<CoverageCounters.Delta> logSummary() {
        final List<CoverageCounters.Delta> deltas = coverage.drain();
        if (store != null && !deltas.isEmpty()) {
            try {
                store.addCounters(deltas);
            } catch (SQLException e) {
                coverage.increment(CoverageMetric.STORE_FAILURE);
                LOG.log(System.Logger.Level.WARNING, "storing coverage counters failed: {0}", e.getClass().getName());
            }
        }
        final String counts = captureCounts().entrySet().stream()
            .map(e -> e.getKey().name().toLowerCase() + "=" + e.getValue())
            .sorted()
            .collect(Collectors.joining(" "));
        final String coverageText = deltas.stream()
            .map(d -> d.metric() + (d.dimension().isEmpty() ? "" : "[" + d.dimension() + "]") + "+" + d.delta())
            .collect(Collectors.joining(" "));
        LOG.log(System.Logger.Level.INFO, "captures processed: {0}; coverage since last summary: {1}",
                counts.isEmpty() ? "none" : counts, coverageText.isEmpty() ? "none" : coverageText);
        return deltas;
    }

    /**
     * Stops receiving, processes the captures already received, logs and stores a last
     * summary, then closes the store.
     */
    @Override
    public void close() throws IOException {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        receiver.close();
        if (pipeline != null) {
            pipeline.close();
        }
        logSummary();
        if (retention != null) {
            retention.close();
        }
        if (store != null) {
            try {
                store.close();
            } catch (SQLException e) {
                throw new IOException("closing the store", e);
            }
        }
    }

    private void handle(Received received) {
        try {
            process(received.proxyInstanceId(), received.capture());
        } finally {
            countCapture(received.capture());
        }
    }

    private void process(String proxyInstanceId, Capture capture) {
        if (!capture.hasHttp()) {
            return;
        }
        final HttpRequest request = capture.getHttp().getRequest();
        final HttpResponse response = capture.getHttp().getResponse();
        final ParsedBody requestBody = parsers.parseBody(request.getBody(), header(request.getHeadersList(), "content-type"),
                                                         header(request.getHeadersList(), "content-encoding"),
                                                         header(request.getHeadersList(), "connect-content-encoding"), "req");
        final ParsedBody responseBody = parsers.parseBody(response.getBody(),
                                                          header(response.getHeadersList(), "content-type"),
                                                          header(response.getHeadersList(), "content-encoding"),
                                                          header(response.getHeadersList(), "connect-content-encoding"),
                                                          "resp");
        final String host = request.getHost().isEmpty() ? capture.getHttp().getConnectHost() : request.getHost();
        final EndpointKey endpoint = router.route(host, request.getMethod(), request.getTarget());
        survey.survey(endpoint, requestBody);
        survey.survey(endpoint, responseBody);
        final LabeledExchange labeled = labeler.label(endpoint, requestBody, responseBody);
        for (Segment segment : labeled.result().segments()) {
            coverage.increment(CoverageMetric.SEGMENTS_LABELED, segment.source() + " " + segment.direction());
        }
        final String endpointName = endpoint.known() ? endpoint.name() : "unknown";
        final List<Detection> detections = detection.detect(labeled);
        for (Detection d : detections) {
            coverage.increment(CoverageMetric.DETECTIONS,
                               d.category() + " " + d.subtype() + " " + d.segment().source() + " " + endpointName);
        }
        try {
            final List<Event> events = classifier.classify(proxyInstanceId, capture, labeled, requestBody);
            store.persist(events, assembler.assemble(detections, events));
        } catch (SQLException | RuntimeException e) {
            coverage.increment(CoverageMetric.STORE_FAILURE);
            // The exception class only: a message could quote a stored value.
            LOG.log(System.Logger.Level.WARNING, "storing capture {0} failed: {1}", capture.getCaptureId(),
                    e.getClass().getName());
        }
    }

    /** The first value of a header, matched ignoring case; null if absent or redacted. */
    private static String header(List<Header> headers, String name) {
        for (Header h : headers) {
            if (h.getName().equalsIgnoreCase(name) && !h.getRedacted()) {
                return h.getValue();
            }
        }
        return null;
    }

    private synchronized void countCapture(Capture capture) {
        captures.merge(capture.getPayloadCase(), 1L, Long::sum);
    }
}
