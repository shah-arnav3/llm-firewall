package dev.llmfirewall.collector.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SqliteStoreTest {

    @TempDir
    Path dir;

    private static void addOne(SqliteStore store) throws SQLException {
        store.addCounters(List.of(new CoverageCounters.Delta(LocalDate.of(2026, 12, 6), CoverageMetric.CAPTURES_RECEIVED, "", 1)));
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
            addOne(store);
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
            addOne(store);
        }
        SqliteStore.open(db).close();
        assertEquals(1, count(db, "SELECT count(*) FROM coverage_counters"));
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
