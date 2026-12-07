package dev.llmfirewall.collector.store;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Runs {@link SqliteStore#deleteOlderThan} once at start and then every 24 h, keeping
 * the last retentionDays: events from before now minus retentionDays, and counters of
 * days before the cutoff's local date, are deleted. It runs on its own daemon thread. A
 * failed pass is logged and the next one still runs.
 */
public final class RetentionJob implements AutoCloseable {

    static final Duration PERIOD = Duration.ofHours(24);

    private static final System.Logger LOG = System.getLogger(RetentionJob.class.getName());

    private final SqliteStore store;
    private final int retentionDays;
    private final Clock clock;
    private ScheduledExecutorService scheduler;

    /** @throws IllegalArgumentException if {@code retentionDays} is less than 1 */
    public RetentionJob(SqliteStore store, int retentionDays, Clock clock) {
        if (retentionDays < 1) {
            throw new IllegalArgumentException("retentionDays must be at least 1: " + retentionDays);
        }
        this.store = store;
        this.retentionDays = retentionDays;
        this.clock = clock;
    }

    public synchronized void start() {
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("retention").unstarted(r));
        scheduler.scheduleAtFixedRate(this::runLogged, 0, PERIOD.toMillis(), TimeUnit.MILLISECONDS);
    }

    /** Runs one pass on the calling thread. @return the number of events deleted */
    public int runOnce() throws SQLException {
        final Instant cutoff = clock.instant().minus(Duration.ofDays(retentionDays));
        return store.deleteOlderThan(cutoff, LocalDate.ofInstant(cutoff, clock.getZone()));
    }

    private void runLogged() {
        try {
            LOG.log(System.Logger.Level.INFO, "retention deleted {0} event(s)", runOnce());
        } catch (SQLException | RuntimeException e) {
            // A scheduled task that throws is never run again.
            LOG.log(System.Logger.Level.WARNING, "retention pass failed: {0}", e.toString());
        }
    }

    @Override
    public synchronized void close() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
