package dev.llmfirewall.collector.detect;

import dev.llmfirewall.collector.label.Source;

import java.time.Instant;
import java.util.UUID;

/**
 * A persisted finding (table {@code findings}). It never contains raw matched text.
 *
 * <p>Invariants, also enforced by SQLite CHECK constraints:
 * <ul>
 *   <li>PII: maskedPreview is non-null. excerpt and contentSha256 are null (a hash of a
 *       short PII value could be brute-forced).</li>
 *   <li>INJECTION: excerpt (PII-masked, at most 200 chars) and contentSha256 are
 *       non-null. maskedPreview is null.</li>
 *   <li>EXFIL: maskedPreview is non-null (the host in clear, query values masked).
 *       excerpt and contentSha256 are null.</li>
 * </ul>
 *
 * @param location      {@code <segment location>@<start>-<end>}
 * @param contentSha256 lower-hex SHA-256 of the whole source segment (NFC, UTF-8), so the
 *                      same injected document can be matched across events
 */
public record Finding(UUID id,
                      UUID eventId,
                      FindingCategory category,
                      String detector,
                      int detectorVersion,
                      String subtype,
                      Source source,
                      String location,
                      double score,
                      String maskedPreview,
                      String excerpt,
                      String contentSha256,
                      Instant createdAt) {}
