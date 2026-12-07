package dev.llmfirewall.collector.store;

import dev.llmfirewall.collector.coverage.CoverageCounters;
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
 * <p>Calls are serialized on one connection, so the store is thread-safe.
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

    @Override
    public synchronized void close() throws SQLException {
        connection.close();
    }
}
