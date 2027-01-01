package dev.llmfirewall.collector.config;

import dev.llmfirewall.collector.detect.pii.BuiltinPiiPatterns;
import dev.llmfirewall.collector.detect.pii.PiiPattern;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

/**
 * The parts of llm-firewall.yaml the collector uses. Paths are already tilde-expanded.
 * Further sections are added as the stages that read them are built.
 */
public record CollectorConfig(Ipc ipc, Processing processing, Detect detect, Store store) {

    /** The proxy-to-collector socket: {@code socketDir/socketName}, and the largest frame accepted. */
    public record Ipc(Path socketDir, String socketName, int maxFrameBytes) {
        public Path socketPath() {
            return socketDir.resolve(socketName);
        }
    }

    /**
     * How captures are processed, from the {@code collector} section.
     *
     * @param workerThreads       threads that parse, label, detect and store
     * @param workQueueCapacity   captures that may wait for a worker before the receiver stops reading
     * @param maxDecodedBodyBytes largest body after decompression, against decompression bombs
     * @param jsonMaxNestingDepth deepest JSON accepted
     * @param jsonMaxStringLength longest JSON string accepted, in characters
     * @param dedupCacheEntries   scanned segments remembered, so re-sent history is not scanned again
     */
    public record Processing(int workerThreads, int workQueueCapacity, int maxDecodedBodyBytes, int jsonMaxNestingDepth,
                             int jsonMaxStringLength, int dedupCacheEntries) {
        /** The values used for keys the file leaves out; they match the example config. */
        public static final Processing DEFAULTS = new Processing(2, 256, 64 << 20, 200, 32 << 20, 100_000);
    }

    /**
     * Which detectors run, from the {@code detect} section.
     *
     * @param piiPatterns         the chosen built-in patterns, then the custom ones
     * @param injectionHeuristics whether the injection phrase heuristics run
     * @param hiddenContent       whether the hidden-content checks run
     * @param minEncodedBlobChars smallest encoded blob the hidden-content checks report
     * @param excerptMaxChars     longest stored injection excerpt, at most the schema's 200
     * @param exfilAllowlist      link domains, with their subdomains, never reported as exfil
     * @param exfilMinQueryChars  query data a link needs before it is reported
     */
    public record Detect(List<PiiPattern> piiPatterns, boolean injectionHeuristics, boolean hiddenContent,
                         int minEncodedBlobChars, int excerptMaxChars, Set<String> exfilAllowlist, int exfilMinQueryChars) {
        public Detect {
            piiPatterns = List.copyOf(piiPatterns);
            exfilAllowlist = Set.copyOf(exfilAllowlist);
        }

        /** The values used for keys the file leaves out; they match the example config. */
        public static Detect defaults() {
            return new Detect(BuiltinPiiPatterns.select(BuiltinPiiPatterns.allNames()), true, true, 512, 200,
                              Set.of("claude.ai", "anthropic.com", "github.com", "wikipedia.org"), 16);
        }
    }

    /** The SQLite database, and how many days of events, findings and counters it keeps. */
    public record Store(Path databasePath, int retentionDays) {}
}
