package dev.llmfirewall.collector.config;

import java.nio.file.Path;

/**
 * The parts of llm-firewall.yaml the collector uses. Paths are already tilde-expanded.
 * Further sections are added as the stages that read them are built.
 */
public record CollectorConfig(Ipc ipc, Processing processing, Store store) {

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

    /** The SQLite database, and how many days of events, findings and counters it keeps. */
    public record Store(Path databasePath, int retentionDays) {}
}
