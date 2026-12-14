package com.shadownetx;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * ALL database (JDBC) code is in this one class.
 * Two tables: users (id + password hash) and audit_log (what happened).
 * Chat messages are never stored.
 */
public final class UserDatabase implements Repository<User, Integer> {
    private final String jdbcUrl;
    private final String username;
    private final String password;

    public UserDatabase(String jdbcUrl, String username, String password) throws SQLException {
        if (jdbcUrl == null || !jdbcUrl.startsWith("jdbc:mysql://")) {
            throw new SQLException("Set SHADOWNETX_DB_URL to a MySQL JDBC URL (jdbc:mysql://host:3306/shadownetx).");
        }
        this.jdbcUrl = jdbcUrl;
        this.username = username;
        this.password = password;
        // Quick check at start-up: can we connect, and do both tables exist?
        try (Connection connection = connect();
             Statement statement = connection.createStatement()) {
            statement.executeQuery("SELECT user_id, created_at FROM users LIMIT 0").close();
            statement.executeQuery("SELECT log_id, user_id, action, detail, created_at FROM audit_log LIMIT 0").close();
        } catch (SQLException exception) {
            throw new SQLException("Could not connect to the database or find its tables. Run db/setup.sql first "
                    + "(run it again if you updated the project), then check the URL, user and password.", exception);
        }
    }

    // =====================================================================
    // Accounts. Each method below is a TRANSACTION:
    // the account change and its audit row are saved together, or not at all.
    // =====================================================================

    public int createUser(String passwordHash) throws SQLException {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);              // 1. start the transaction
            try {
                int id = insertUser(connection, passwordHash);                    // 2. first step
                insertAudit(connection, id, "REGISTER", "account created");       // 3. second step
                connection.commit();                      // 4. both worked: save them
                return id;
            } catch (SQLException exception) {
                rollback(connection, exception);          // 5. something failed: undo both
                throw exception;
            }
        }
    }

    public boolean updatePassword(int userId, String passwordHash) throws SQLException {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                boolean changed = false;
                try (PreparedStatement statement = connection.prepareStatement(
                        "UPDATE users SET password_hash = ? WHERE user_id = ?")) {
                    statement.setString(1, passwordHash);   // first ? in the SQL
                    statement.setInt(2, userId);            // second ?
                    changed = statement.executeUpdate() == 1;   // executeUpdate returns rows changed
                }
                if (changed) insertAudit(connection, userId, "PASSWORD_CHANGED", "password updated");
                connection.commit();
                return changed;
            } catch (SQLException exception) {
                rollback(connection, exception);
                throw exception;
            }
        }
    }

    public boolean deleteUser(int userId, int actorId) throws SQLException {
        try (Connection connection = connect()) {
            connection.setAutoCommit(false);
            try {
                boolean removed = false;
                try (PreparedStatement statement = connection.prepareStatement("DELETE FROM users WHERE user_id = ?")) {
                    statement.setInt(1, userId);
                    removed = statement.executeUpdate() == 1;
                }
                if (removed) insertAudit(connection, actorId, "USER_REMOVED", "removed account " + userId);
                connection.commit();
                return removed;
            } catch (SQLException exception) {
                rollback(connection, exception);
                throw exception;
            }
        }
    }

    /** Returns the stored hash, or an empty Optional if there is no such user. */
    public Optional<String> passwordHash(int userId) throws SQLException {
        try (Connection connection = connect();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT password_hash FROM users WHERE user_id = ?")) {
            statement.setInt(1, userId);
            try (ResultSet rows = statement.executeQuery()) {
                if (rows.next()) return Optional.of(rows.getString("password_hash"));
                return Optional.empty();
            }
        }
    }

    // =====================================================================
    // Reading users: each ResultSet row becomes a User object.
    // =====================================================================

    @Override public Optional<User> findById(Integer id) throws SQLException {
        try (Connection connection = connect();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT user_id, created_at FROM users WHERE user_id = ?")) {
            statement.setInt(1, id);
            try (ResultSet rows = statement.executeQuery()) {
                if (rows.next()) return Optional.of(rowToUser(rows));
                return Optional.empty();
            }
        }
    }

    @Override public List<User> findAll() throws SQLException {
        List<User> users = new ArrayList<>();
        try (Connection connection = connect();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT user_id, created_at FROM users ORDER BY user_id")) {
            while (rows.next()) {                 // next() moves to the next row, false at the end
                users.add(rowToUser(rows));
            }
        }
        return users;
    }

    @Override public long count() throws SQLException {
        try (Connection connection = connect();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT COUNT(*) FROM users")) {
            rows.next();
            return rows.getLong(1);
        }
    }

    private static User rowToUser(ResultSet rows) throws SQLException {
        int id = rows.getInt("user_id");
        var createdAt = rows.getTimestamp("created_at").toLocalDateTime();
        return new User(id, createdAt);
    }

    // =====================================================================
    // Audit log
    // =====================================================================

    /** Saves one event on its own (no transaction needed). userId may be null. */
    public void logEvent(Integer userId, String action, String detail) throws SQLException {
        try (Connection connection = connect()) {
            insertAudit(connection, userId, action, detail);
        }
    }

    /** The newest 5000 events, oldest first. */
    public List<AuditEntry> auditEntries() throws SQLException {
        List<AuditEntry> entries = new ArrayList<>();
        try (Connection connection = connect();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "SELECT log_id, user_id, action, detail, created_at FROM audit_log ORDER BY log_id DESC LIMIT 5000")) {
            while (rows.next()) {
                int rawUserId = rows.getInt("user_id");
                Integer userId = rows.wasNull() ? null : rawUserId;   // the column can be NULL in the database
                entries.add(new AuditEntry(rows.getInt("log_id"), userId, rows.getString("action"),
                        rows.getString("detail"), rows.getTimestamp("created_at").toLocalDateTime()));
            }
        }
        entries.sort(Comparator.comparingInt(AuditEntry::id));        // oldest first
        return entries;
    }

    // =====================================================================
    // Metadata (information about the database itself)
    // =====================================================================

    public List<String> databaseInfo() throws SQLException {
        List<String> lines = new ArrayList<>();
        try (Connection connection = connect()) {
            DatabaseMetaData meta = connection.getMetaData();
            lines.add("Database product: " + meta.getDatabaseProductName());
            lines.add("Database version: " + meta.getDatabaseProductVersion());
            lines.add("JDBC driver: " + meta.getDriverName());
            lines.add("Driver version: " + meta.getDriverVersion());
            lines.add("Connected as: " + meta.getUserName());
        }
        return lines;
    }

    /** Column count, names and types of one table. Only our own two table names are allowed. */
    public List<String> describeTable(String table) throws SQLException {
        if (!table.equals("users") && !table.equals("audit_log")) {
            throw new IllegalArgumentException("Unknown table.");
        }
        List<String> lines = new ArrayList<>();
        try (Connection connection = connect();
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT * FROM " + table + " LIMIT 0")) {
            ResultSetMetaData meta = rows.getMetaData();
            lines.add("Table " + table + " (" + meta.getColumnCount() + " columns)");
            for (int i = 1; i <= meta.getColumnCount(); i++) {       // JDBC columns start at 1
                lines.add("  " + meta.getColumnName(i) + " : " + meta.getColumnTypeName(i));
            }
        }
        return lines;
    }

    public List<String> allTableDescriptions() throws SQLException {
        List<String> lines = new ArrayList<>();
        lines.addAll(describeTable("users"));
        lines.addAll(describeTable("audit_log"));
        return lines;
    }

    // =====================================================================
    // Small helpers
    // =====================================================================

    private static int insertUser(Connection connection, String passwordHash) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO users(password_hash) VALUES (?)", Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, passwordHash);
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {     // the new auto-generated user_id
                if (!keys.next()) throw new SQLException("The database did not return the new account ID.");
                return keys.getInt(1);
            }
        }
    }

    private static void insertAudit(Connection connection, Integer userId, String action, String detail)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO audit_log(user_id, action, detail) VALUES (?, ?, ?)")) {
            if (userId == null) statement.setNull(1, Types.INTEGER);
            else statement.setInt(1, userId);
            statement.setString(2, action);
            if (detail.length() > 200) detail = detail.substring(0, 200);   // column is 200 characters
            statement.setString(3, detail);
            statement.executeUpdate();
        }
    }

    /** Undo the unsaved steps and print the error details (SQLState and error code). */
    private static void rollback(Connection connection, SQLException error) throws SQLException {
        System.out.println("Transaction rolled back. SQLState=" + error.getSQLState()
                + ", errorCode=" + error.getErrorCode() + ", message=" + error.getMessage());
        connection.rollback();
    }

    private Connection connect() throws SQLException {
        return DriverManager.getConnection(jdbcUrl, username, password);
    }
}
