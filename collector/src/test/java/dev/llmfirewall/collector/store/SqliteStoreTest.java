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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SqliteStoreTest {

    private static final Instant AT = Instant.parse("2026-12-06T12:00:00.123Z");

    @TempDir
    Path dir;

    private static Event event() {
        return new Event(UUID.randomUUID(), AT, EventType.MESSAGE_SENT, ClientPath.UI, "claude.ai", "POST",
                         "/api/organizations/{org}/chat_conversations/{conv}/completion", Optional.of("org"),
                         Optional.of("conv"), Optional.of("claude-opus-5-5"), 200, 10, 20, true, false, List.of("pdf", "txt"),
                         30, "claude-ai.completion@2", new Event.CaptureRef("proxy-1", 7, 3, 2));
    }

    private static Finding finding(UUID eventId, FindingCategory category, Source source, String preview, String excerpt,
                                   String sha256) {
        return new Finding(UUID.randomUUID(), eventId, category, "d", 1, "s", source, "req:$.x@0-5", 1.0,
                           preview, excerpt, sha256, AT);
    }

    private long count(Path db, String sql) throws SQLException {
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db);
             Statement s = c.createStatement();
             ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getLong(1);
        }
    }

    @Test
    void createsDatabaseAndWalFilesWithMode0600() throws Exception {
        final Path db = dir.resolve("new/llm-firewall.db");
        try (SqliteStore store = SqliteStore.open(db)) {
            store.persist(List.of(event()), List.of());
            for (String suffix : List.of("", "-wal", "-shm")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(Path.of(db + suffix))),
                             suffix);
            }
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(db.getParent())));
        }
    }

    @Test
    void restrictsAnExistingFile() throws Exception {
        final Path db = dir.resolve("old.db");
        Files.createFile(db, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--")));
        SqliteStore.open(db).close();
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(db)));
    }

    @Test
    void persistsEventsAndFindingsInOneTransaction() throws Exception {
        final Path db = dir.resolve("db");
        final Event event = event();
        try (SqliteStore store = SqliteStore.open(db)) {
            store.persist(List.of(event), List.of(
                finding(event.id(), FindingCategory.PII, Source.USER_TYPED, "some\u2026(19 chars)", null, null),
                finding(event.id(), FindingCategory.INJECTION, Source.TELEMETRY, null, "excerpt", "a".repeat(64))));
        }
        assertEquals(1, count(db, "SELECT count(*) FROM events WHERE file_types = 'pdf,txt' AND occurred_at = "
                                  + AT.toEpochMilli() + " AND request_truncated = 1 AND proxy_instance_id = 'proxy-1'"));
        assertEquals(2, count(db, "SELECT count(*) FROM findings WHERE event_id = '" + event.id() + "'"));
    }

    @Test
    void checkConstraintRejectsPiiFindingWithExcerptAndRollsBack() throws Exception {
        final Path db = dir.resolve("db");
        final Event event = event();
        try (SqliteStore store = SqliteStore.open(db)) {
            assertThrows(SQLException.class, () -> store.persist(List.of(event), List.of(
                finding(event.id(), FindingCategory.PII, Source.UNKNOWN, "p", "raw excerpt", null))));
            store.persist(List.of(event()), List.of());
        }
        assertEquals(1, count(db, "SELECT count(*) FROM events"), "the rejected exchange left no event");
    }

    @Test
    void checkConstraintRejectsInjectionOnUserTyped() throws Exception {
        final Event event = event();
        try (SqliteStore store = SqliteStore.open(dir.resolve("db"))) {
            assertThrows(SQLException.class, () -> store.persist(List.of(event), List.of(
                finding(event.id(), FindingCategory.INJECTION, Source.USER_TYPED, null, "e", "a".repeat(64)))));
        }
    }

    @Test
    void checkConstraintRejectsALongExcerpt() throws Exception {
        final Event event = event();
        try (SqliteStore store = SqliteStore.open(dir.resolve("db"))) {
            assertThrows(SQLException.class, () -> store.persist(List.of(event), List.of(
                finding(event.id(), FindingCategory.INJECTION, Source.UNKNOWN, null, "e".repeat(201), "a".repeat(64)))));
        }
    }

    @Test
    void countersUpsertByDayMetricDimension() throws Exception {
        final Path db = dir.resolve("db");
        final LocalDate day = LocalDate.of(2026, 12, 6);
        try (SqliteStore store = SqliteStore.open(db)) {
            store.addCounters(List.of(new CoverageCounters.Delta(day, CoverageMetric.CAPTURES_RECEIVED, "", 2),
                                      new CoverageCounters.Delta(day, CoverageMetric.DETECTIONS, "PII email", 1)));
            store.addCounters(List.of(new CoverageCounters.Delta(day, CoverageMetric.CAPTURES_RECEIVED, "", 3),
                                      new CoverageCounters.Delta(day.plusDays(1), CoverageMetric.CAPTURES_RECEIVED, "", 4)));
        }
        assertEquals(5, count(db, "SELECT value FROM coverage_counters WHERE day = '2026-12-06' AND metric = 'CAPTURES_RECEIVED'"));
        assertEquals(3, count(db, "SELECT count(*) FROM coverage_counters"));
    }

    @Test
    void reopeningKeepsDataAndAppliesPragmas() throws Exception {
        final Path db = dir.resolve("db");
        try (SqliteStore store = SqliteStore.open(db)) {
            store.persist(List.of(event()), List.of());
        }
        SqliteStore.open(db).close();
        assertEquals(1, count(db, "SELECT count(*) FROM events"));
        assertEquals(2, count(db, "PRAGMA auto_vacuum"), "2 is INCREMENTAL");
        assertEquals(1, count(db, "SELECT count(*) FROM schema_meta WHERE key = 'version' AND value = '1'"));
    }

    @Test
    void refusesAnotherSchemaVersion() throws Exception {
        final Path db = dir.resolve("db");
        SqliteStore.open(db).close();
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db); Statement s = c.createStatement()) {
            s.executeUpdate("UPDATE schema_meta SET value = '2' WHERE key = 'version'");
        }
        assertThrows(SQLException.class, () -> SqliteStore.open(db));
    }
}
