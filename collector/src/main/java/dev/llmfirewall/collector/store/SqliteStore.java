package dev.llmfirewall.collector.store;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.detect.Finding;
import dev.llmfirewall.collector.event.Event;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * SQLite persistence (sqlite-jdbc). The schema is in {@code schema.sql} next to this
 * class on the classpath.
 *
 * <p>Open sequence: create the parent directory 0700 and the database file 0600 if
 * they are missing, and chmod an existing file to 0600. SQLite gives the -wal and -shm
 * files the database file's mode. Then apply {@code auto_vacuum=INCREMENTAL} (it only
 * takes effect before the first table exists), {@code journal_mode=WAL},
 * {@code secure_delete=ON} and {@code foreign_keys=ON}, and create the schema if
 * {@code schema_meta} has no version.
 *
 * <p>Each {@link #persist} call is one transaction. Calls are serialized on one
 * connection, so the store is thread-safe.
 */
public final class SqliteStore implements AutoCloseable {

    static final int SCHEMA_VERSION = 1;

    private static final Set<PosixFilePermission> OWNER_ONLY_FILE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OWNER_ONLY_DIR = PosixFilePermissions.fromString("rwx------");

    private final Connection connection;

    private SqliteStore(Connection connection) {
        this.connection = connection;
    }

    /**
     * @throws IOException  if the file or its directory cannot be created or restricted
     * @throws SQLException if the database cannot be opened, or holds a schema version
     *                      other than {@link #SCHEMA_VERSION}
     */
    public static SqliteStore open(Path databasePath) throws IOException, SQLException {
        final Path parent = databasePath.toAbsolutePath().getParent();
        if (!Files.isDirectory(parent)) {
            Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(OWNER_ONLY_DIR));
        }
        if (Files.exists(databasePath)) {
            Files.setPosixFilePermissions(databasePath, OWNER_ONLY_FILE);
        } else {
            Files.createFile(databasePath, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FILE));
        }
        final Connection connection = DriverManager.getConnection("jdbc:sqlite:" + databasePath);
        try {
            try (Statement s = connection.createStatement()) {
                s.execute("PRAGMA auto_vacuum=INCREMENTAL");
                s.execute("PRAGMA journal_mode=WAL");
                s.execute("PRAGMA secure_delete=ON");
                s.execute("PRAGMA foreign_keys=ON");
            }
            migrate(connection);
        } catch (SQLException | IOException | RuntimeException e) {
            connection.close();
            throw e;
        }
        return new SqliteStore(connection);
    }

    private static void migrate(Connection connection) throws SQLException, IOException {
        final Optional<String> version = version(connection);
        if (version.isPresent()) {
            if (!version.get().equals(Integer.toString(SCHEMA_VERSION))) {
                throw new SQLException("unsupported schema version " + version.get() + ", expected " + SCHEMA_VERSION);
            }
            return;
        }
        final String schema;
        try (InputStream in = SqliteStore.class.getResourceAsStream("schema.sql")) {
            if (in == null) {
                throw new IOException("schema.sql is missing from the classpath");
            }
            schema = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        connection.setAutoCommit(false);
        try (Statement s = connection.createStatement()) {
            for (String statement : schema.split(";\\s*\\n")) {
                if (!statement.lines().allMatch(line -> line.isBlank() || line.strip().startsWith("--"))) {
                    s.executeUpdate(statement);
                }
            }
            s.executeUpdate("INSERT INTO schema_meta (key, value) VALUES ('version', '" + SCHEMA_VERSION + "')");
            connection.commit();
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private static Optional<String> version(Connection connection) throws SQLException {
        try (Statement s = connection.createStatement();
             ResultSet tables = s.executeQuery("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_meta'")) {
            if (!tables.next()) {
                return Optional.empty();
            }
        }
        try (Statement s = connection.createStatement();
             ResultSet row = s.executeQuery("SELECT value FROM schema_meta WHERE key = 'version'")) {
            return row.next() ? Optional.of(row.getString(1)) : Optional.empty();
        }
    }

    /**
     * Inserts an exchange's events and their findings in one transaction: all or none.
     *
     * @throws SQLException if a row is rejected, for example by a CHECK constraint
     */
    public synchronized void persist(List<Event> events, List<Finding> findings) throws SQLException {
        connection.setAutoCommit(false);
        try (PreparedStatement e = connection.prepareStatement(
                 "INSERT INTO events (id, occurred_at, type, client_path, host, method, path_template, org_id, conversation_id,"
                 + " model, status, request_bytes, response_bytes, request_truncated, response_truncated, file_types,"
                 + " file_bytes, adapter_id, proxy_instance_id, capture_id, connection_id, exchange_index)"
                 + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
             PreparedStatement f = connection.prepareStatement(
                 "INSERT INTO findings (id, event_id, created_at, category, detector, detector_version, subtype, source,"
                 + " location, score, masked_preview, excerpt, content_sha256)"
                 + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            for (Event event : events) {
                e.setString(1, event.id().toString());
                e.setLong(2, event.occurredAt().toEpochMilli());
                e.setString(3, event.type().name());
                e.setString(4, event.clientPath().name());
                e.setString(5, event.host());
                e.setString(6, event.method());
                e.setString(7, event.pathTemplate());
                e.setString(8, event.orgId().orElse(null));
                e.setString(9, event.conversationId().orElse(null));
                e.setString(10, event.model().orElse(null));
                e.setInt(11, event.status());
                e.setLong(12, event.requestBytes());
                e.setLong(13, event.responseBytes());
                e.setInt(14, event.requestTruncated() ? 1 : 0);
                e.setInt(15, event.responseTruncated() ? 1 : 0);
                if (event.fileTypes().isEmpty()) {
                    e.setNull(16, Types.VARCHAR);
                } else {
                    e.setString(16, String.join(",", event.fileTypes()));
                }
                e.setLong(17, event.fileBytes());
                e.setString(18, event.adapterId());
                e.setString(19, event.capture().proxyInstanceId());
                e.setLong(20, event.capture().captureId());
                e.setLong(21, event.capture().connectionId());
                e.setInt(22, event.capture().exchangeIndex());
                e.executeUpdate();
            }
            for (Finding finding : findings) {
                f.setString(1, finding.id().toString());
                f.setString(2, finding.eventId().toString());
                f.setLong(3, finding.createdAt().toEpochMilli());
                f.setString(4, finding.category().name());
                f.setString(5, finding.detector());
                f.setInt(6, finding.detectorVersion());
                f.setString(7, finding.subtype());
                f.setString(8, finding.source().name());
                f.setString(9, finding.location());
                f.setDouble(10, finding.score());
                f.setString(11, finding.maskedPreview());
                f.setString(12, finding.excerpt());
                f.setString(13, finding.contentSha256());
                f.executeUpdate();
            }
            connection.commit();
        } catch (SQLException ex) {
            connection.rollback();
            throw ex;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    /**
     * Adds each delta to its (day, metric, dimension) row, creating the row if needed,
     * in one transaction.
     */
    public synchronized void addCounters(List<CoverageCounters.Delta> deltas) throws SQLException {
        connection.setAutoCommit(false);
        try (PreparedStatement s = connection.prepareStatement(
                 "INSERT INTO coverage_counters (day, metric, dimension, value) VALUES (?, ?, ?, ?)"
                 + " ON CONFLICT (day, metric, dimension) DO UPDATE SET value = value + excluded.value")) {
            for (CoverageCounters.Delta d : deltas) {
                s.setString(1, d.day().toString());
                s.setString(2, d.metric().name());
                s.setString(3, d.dimension());
                s.setLong(4, d.delta());
                s.executeUpdate();
            }
            connection.commit();
        } catch (SQLException ex) {
            connection.rollback();
            throw ex;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    /**
     * Deletes the events that occurred before {@code cutoff}, with their findings, and the
     * counters of days before {@code firstDayKept}, then returns the freed pages to the
     * file system.
     *
     * @return the number of events deleted
     */
    public synchronized int deleteOlderThan(Instant cutoff, LocalDate firstDayKept) throws SQLException {
        final int deleted;
        connection.setAutoCommit(false);
        try (PreparedStatement events = connection.prepareStatement("DELETE FROM events WHERE occurred_at < ?");
             PreparedStatement counters = connection.prepareStatement("DELETE FROM coverage_counters WHERE day < ?")) {
            events.setLong(1, cutoff.toEpochMilli());
            deleted = events.executeUpdate();
            counters.setString(1, firstDayKept.toString());
            counters.executeUpdate();
            connection.commit();
        } catch (SQLException ex) {
            connection.rollback();
            throw ex;
        } finally {
            connection.setAutoCommit(true);
        }
        try (Statement s = connection.createStatement()) {
            s.execute("PRAGMA incremental_vacuum");
        }
        return deleted;
    }

    @Override
    public synchronized void close() throws SQLException {
        connection.close();
    }
}
