package dev.llmfirewall.collector.event;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * One persisted activity record (table {@code events}). It contains metadata only and no content.
 *
 * @param id                random UUID
 * @param occurredAt        the capture's start time
 * @param type              the classified activity
 * @param clientPath        which desktop path produced it
 * @param host              request host
 * @param method            HTTP method
 * @param pathTemplate      the routed template (never the raw path, which may carry query data)
 * @param orgId             from the URL path, if present
 * @param conversationId    from the URL path, if present
 * @param model             model id, if known
 * @param status            HTTP status, 0 if no response head arrived
 * @param requestBytes      wire bytes
 * @param responseBytes     wire bytes
 * @param requestTruncated  capture cap hit on the request
 * @param responseTruncated capture cap hit on the response
 * @param fileTypes         of the uploaded files, for FILE_UPLOADED. File names are never stored.
 * @param fileBytes         total uploaded bytes captured
 * @param adapterId         {@code id@version} of the adapter that labeled it
 * @param capture           back-reference for gap and orphan analysis
 */
public record Event(UUID id,
                    Instant occurredAt,
                    EventType type,
                    ClientPath clientPath,
                    String host,
                    String method,
                    String pathTemplate,
                    Optional<String> orgId,
                    Optional<String> conversationId,
                    Optional<String> model,
                    int status,
                    long requestBytes,
                    long responseBytes,
                    boolean requestTruncated,
                    boolean responseTruncated,
                    List<String> fileTypes,
                    long fileBytes,
                    String adapterId,
                    CaptureRef capture) {

    public record CaptureRef(String proxyInstanceId, long captureId, long connectionId, int exchangeIndex) {}
}
