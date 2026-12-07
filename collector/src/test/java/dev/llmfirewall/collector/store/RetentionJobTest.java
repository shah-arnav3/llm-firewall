package dev.llmfirewall.collector.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import dev.llmfirewall.collector.detect.Finding;
import dev.llmfirewall.collector.detect.FindingCategory;
import dev.llmfirewall.collector.event.ClientPath;
import dev.llmfirewall.collector.event.Event;
import dev.llmfirewall.collector.event.EventType;
import dev.llmfirewall.collector.label.Source;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RetentionJobTest {

    private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneId.of("UTC"));

    @TempDir
    Path dir;

    private static Event event(Instant at) {
        return new Event(UUID.randomUUID(), at, EventType.MESSAGE_SENT, ClientPath.UI, "claude.ai", "POST", "/x",
                         Optional.empty(), Optional.empty(), Optional.empty(), 200, 0, 0, false, false, List.of(), 0,
                         "test@1", new Event.CaptureRef("p", 1, 1, 0));
    }

    private static void storeWithFinding(SqliteStore store, Event event) throws SQLException {
        store.persist(List.of(event), List.of(new Finding(UUID.randomUUID(), event.id(), FindingCategory.PII, "d", 1, "email",
                                                          Source.UNKNOWN, "req:$.x@0-5", 1.0, "p", null, null, NOW)));
    }

    private long count(Path db, String table) throws SQLException {
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db);
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery("SELECT count(*) FROM " + table)) {
            r.next();
            return r.getLong(1);
        }
    }

    @Test
    void retentionDeletesOldEventsAndCascadesFindings() throws Exception {
        final Path db = dir.resolve("db");
        try (SqliteStore store = SqliteStore.open(db)) {
            storeWithFinding(store, event(NOW.minus(Duration.ofDays(90)).minusMillis(1)));
            storeWithFinding(store, event(NOW.minus(Duration.ofDays(90))));
            storeWithFinding(store, event(NOW));
            assertEquals(1, new RetentionJob(store, 90, CLOCK).runOnce());
        }
        assertEquals(2, count(db, "events"));
        assertEquals(2, count(db, "findings"));
    }

    @Test
    void retentionDeletesCountersOfDaysBeforeTheCutoffDay() throws Exception {
        final Path db = dir.resolve("db");
        final LocalDate cutoffDay = LocalDate.of(2026, 9, 7);
        try (SqliteStore store = SqliteStore.open(db)) {
            for (LocalDate day : List.of(cutoffDay.minusDays(1), cutoffDay, cutoffDay.plusDays(1))) {
                store.addCounters(List.of(new CoverageCounters.Delta(day, CoverageMetric.CAPTURES_RECEIVED, "", 1)));
            }
            new RetentionJob(store, 90, CLOCK).runOnce();
        }
        assertEquals(2, count(db, "coverage_counters"));
    }

    @Test
    void rejectsLessThanOneDay() throws Exception {
        try (SqliteStore store = SqliteStore.open(dir.resolve("db"))) {
            assertThrows(IllegalArgumentException.class, () -> new RetentionJob(store, 0, CLOCK));
        }
    }
}
