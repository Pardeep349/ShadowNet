package com.shadownetx;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import java.io.BufferedWriter;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The HTTPS server. Each URL (like /api/login) has one method below that answers it.
 * Order to read: handle() -> register() -> login() -> authenticate() -> room methods -> owner tools.
 */
public final class ChatServer implements AutoCloseable {
    private static final int MAX_BODY_BYTES = 16_384;
    private static final int MAX_MESSAGE_CHARS = 500;
    private static final Duration IDLE_LIMIT = Duration.ofMinutes(30);

    /** A logged-in session. lastSeen is updated on every request so idle sessions can expire. */
    private static final class Session {
        final int userId;
        volatile Instant lastSeen = Instant.now();
        Session(int userId) { this.userId = userId; }
    }

    private final ObjectMapper json = new ObjectMapper();
    private final UserDatabase database;
    private final PasswordService passwords = new PasswordService();
    private final InvitationManager invitations = new InvitationManager();
    private final LiveRoom room = new LiveRoom();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Path stateDirectory;
    private final HttpsServer server;
    private final ExecutorService workers;
    private final ScheduledExecutorService cleaner;
    private final String fingerprint;
    // A separate lock just for the message counter. Only the one line that changes it is locked.
    private final Object counterLock = new Object();
    private int messagesSent = 0;

    public ChatServer(Path stateDirectory, int port, String databaseUrl, String databaseUser,
                      String databasePassword) throws Exception {
        this(stateDirectory, port, new UserDatabase(databaseUrl, databaseUser, databasePassword));
    }

    ChatServer(Path stateDirectory, int port, UserDatabase database) throws Exception {
        Files.createDirectories(stateDirectory);
        try {
            Files.setPosixFilePermissions(stateDirectory, java.util.EnumSet.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                    java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE));
        } catch (UnsupportedOperationException ignored) { }
        this.stateDirectory = stateDirectory;
        this.database = database;
        TransportSecurity.ServerTls tls = TransportSecurity.serverContext(stateDirectory);
        fingerprint = tls.fingerprint();
        server = HttpsServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls.context()));
        server.createContext("/api/", this::handle);

        AtomicInteger counter = new AtomicInteger();
        ThreadFactory factory = task -> {
            Thread thread = new Thread(task, "shadownetx-request-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        // Every chat client keeps one long-poll request open (up to 20 s). A fixed pool of 16 threads would be
        // used up by 16 chatters and block everything else, so the pool grows as needed instead.
        workers = Executors.newCachedThreadPool(factory);
        server.setExecutor(workers);
        cleaner = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "shadownetx-cleaner");
            thread.setDaemon(true);
            return thread;
        });
    }

    public void start() {
        server.start();
        cleaner.scheduleWithFixedDelay(this::cleanup, 1, 1, TimeUnit.MINUTES);
        System.out.println("ShadowNetX HTTPS server ready on port " + server.getAddress().getPort());
        System.out.println("Share this SHA-256 fingerprint with clients for first connection:");
        System.out.println(fingerprint);
        System.out.println("Only user IDs and salted password hashes are stored in MySQL.");
    }

    public int port() { return server.getAddress().getPort(); }
    public String certificateFingerprint() { return fingerprint; }

    // ---------- Routing: which method answers which URL ----------

    private void handle(HttpExchange exchange) throws IOException {
        try {
            String key = exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath();
            switch (key) {
                case "GET /api/ping" -> send(exchange, 200, Map.of("status", "ready", "app", "ShadowNetX"));
                case "POST /api/register" -> register(exchange);
                case "POST /api/login" -> login(exchange);
                case "POST /api/logout" -> logout(exchange);
                case "POST /api/password" -> changePassword(exchange);
                case "POST /api/users/remove" -> removeUser(exchange);
                case "POST /api/invitations" -> createInvitations(exchange);
                case "POST /api/room/join" -> joinRoom(exchange);
                case "POST /api/room/send" -> sendRoomMessage(exchange);
                case "GET /api/room/poll" -> pollRoom(exchange);
                case "POST /api/room/leave" -> leaveRoom(exchange);
                case "GET /api/room/online" -> onlineMembers(exchange);
                // owner tools
                case "POST /api/invitations/export" -> exportInvitations(exchange);
                case "POST /api/invitations/import" -> importInvitations(exchange);
                case "GET /api/admin/users" -> listUsers(exchange);
                case "GET /api/admin/report" -> report(exchange);
                case "POST /api/admin/report/export" -> exportReport(exchange);
                case "GET /api/admin/dbinfo" -> databaseInfo(exchange);
                case "GET /api/admin/health" -> health(exchange);
                default -> send(exchange, 404, Map.of("error", "Unknown ShadowNetX endpoint."));
            }
        } catch (ValidationException exception) {
            // A normal mistake by the user (wrong password, bad input): tell them why.
            sendQuietly(exchange, 400, Map.of("error", exception.getMessage()));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            sendQuietly(exchange, 503, Map.of("error", "Request was interrupted."));
        } catch (SQLException exception) {
            System.out.println("Database error. SQLState=" + exception.getSQLState()
                    + ", errorCode=" + exception.getErrorCode() + ", message=" + exception.getMessage());
            sendQuietly(exchange, 500, Map.of("error", "Account database error."));
        } catch (GeneralSecurityException exception) {
            sendQuietly(exchange, 500, Map.of("error", "Password security operation failed."));
        } catch (RuntimeException exception) {
            sendQuietly(exchange, 400, Map.of("error", safeMessage(exception)));
        } catch (Exception exception) {
            sendQuietly(exchange, 500, Map.of("error", "Request could not be completed."));
        } finally {
            exchange.close();
        }
    }

    // ---------- Accounts ----------

    private synchronized void register(HttpExchange exchange) throws Exception {
        Map<String, Object> body = body(exchange);
        char[] password = string(body, "password").toCharArray();
        try {
            if (password.length < 8 || password.length > 128) throw new ValidationException("Password must be 8–128 characters.");
            boolean firstAccount = database.count() == 0;
            String code = optionalString(body, "invitationCode");
            if (firstAccount) {
                if (!code.isBlank()) throw new ValidationException("The first account is created without an invitation and becomes owner.");
            } else if (!invitations.isActive(code)) {
                throw new ValidationException("A valid one-use invitation key is required.");
            }
            int id = database.createUser(passwords.hash(password));   // user row + audit row, one transaction
            if (!firstAccount && !invitations.consume(code)) {
                database.deleteUser(id, id);
                throw new ValidationException("The invitation key expired or was already used. Please request another key.");
            }
            send(exchange, 201, Map.of("userId", id, "role", Member.of(id).role()));
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
    }

    private void login(HttpExchange exchange) throws Exception {
        Map<String, Object> body = body(exchange);
        int userId = integer(body, "userId");
        char[] password = string(body, "password").toCharArray();
        try {
            Optional<String> stored = database.passwordHash(userId);
            if (stored.isEmpty() || !passwords.verify(password, stored.get())) {
                audit(userId, "LOGIN_FAILED", "wrong user ID or password");
                throw new ValidationException("Invalid user ID or password.");
            }
            String token = UUID.randomUUID().toString();
            sessions.put(token, new Session(userId));
            audit(userId, "LOGIN", "session started");
            send(exchange, 200, Map.of("token", token, "userId", userId,
                    "owner", Member.of(userId).canManageAccounts()));
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
    }

    private void logout(HttpExchange exchange) throws Exception {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        int userId = authenticate(exchange);
        if (header != null) sessions.remove(header.substring(7));
        room.leave(userId);
        send(exchange, 200, Map.of("status", "logged out"));
    }

    private void changePassword(HttpExchange exchange) throws Exception {
        int userId = authenticate(exchange);
        char[] password = string(body(exchange), "newPassword").toCharArray();
        try {
            if (password.length < 8 || password.length > 128) throw new ValidationException("Password must be 8–128 characters.");
            database.updatePassword(userId, passwords.hash(password));
            send(exchange, 200, Map.of("status", "password changed"));
        } finally { java.util.Arrays.fill(password, '\0'); }
    }

    private void removeUser(HttpExchange exchange) throws Exception {
        int owner = requireOwner(exchange);
        int userId = integer(body(exchange), "userId");
        if (userId == Member.OWNER_ID) throw new ValidationException("The owner account cannot be removed.");
        boolean removed = database.deleteUser(userId, owner);
        if (removed) {
            sessions.entrySet().removeIf(session -> session.getValue().userId == userId);
            room.leave(userId);
        }
        send(exchange, removed ? 200 : 404, Map.of("removed", removed));
    }

    // ---------- Invitations ----------

    private void createInvitations(HttpExchange exchange) throws Exception {
        int owner = requireOwner(exchange);
        int count = integer(body(exchange), "count");
        List<Map<String, Object>> result = new ArrayList<>();
        for (InvitationManager.Invitation invitation : invitations.create(count)) {
            result.add(Map.of("code", invitation.code(), "expiresAt", invitation.expiresAt().toString()));
        }
        audit(owner, "INVITES_CREATED", count + " key(s)");
        send(exchange, 200, Map.of("invitations", result));
    }

    private void exportInvitations(HttpExchange exchange) throws Exception {
        int owner = requireOwner(exchange);
        Path file = stateDirectory.resolve("invitations.csv");
        invitations.exportCsv(file);
        audit(owner, "INVITES_EXPORTED", "csv file written");
        send(exchange, 200, Map.of("message", "Saved " + invitations.activeInvitations().size()
                + " active key(s) to " + file));
    }

    private void importInvitations(HttpExchange exchange) throws Exception {
        int owner = requireOwner(exchange);
        Path file = stateDirectory.resolve("invitations.csv");
        try {
            int added = invitations.importCsv(file);
            audit(owner, "INVITES_IMPORTED", added + " key(s)");
            send(exchange, 200, Map.of("message", "Imported " + added + " new key(s) from " + file));
        } catch (NoSuchFileException exception) {
            throw new ValidationException("No invitations.csv found. Export first.");
        }
    }

    // ---------- Live room ----------

    private void joinRoom(HttpExchange exchange) throws Exception {
        int userId = authenticate(exchange);
        room.join(userId);
        send(exchange, 200, Map.of("userId", userId, "members", room.memberIds()));
    }

    private void sendRoomMessage(HttpExchange exchange) throws Exception {
        int userId = authenticate(exchange);
        String text = string(body(exchange), "message").strip();
        if (text.isEmpty() || text.length() > MAX_MESSAGE_CHARS) {
            throw new ValidationException("Message must contain 1–500 characters.");
        }
        if (text.contains("\n") || text.contains("\r")) throw new ValidationException("Send one message per line.");
        LiveRoom.ChatMessage message = room.publish(userId, text);
        synchronized (counterLock) {      // synchronized BLOCK: lock only the critical part, not the whole method
            messagesSent++;
        }
        send(exchange, 201, Map.of("sequence", message.sequence(), "sentAt", message.sentAt().toString()));
    }

    private void pollRoom(HttpExchange exchange) throws Exception {
        int userId = authenticate(exchange);
        LiveRoom.ChatMessage message = room.awaitMessage(userId, Duration.ofSeconds(20));
        if (message == null) send(exchange, 204, Map.of());
        else send(exchange, 200, Map.of("sequence", message.sequence(), "senderId", message.senderId(),
                "message", message.text(), "sentAt", message.sentAt().toString()));
    }

    private void leaveRoom(HttpExchange exchange) throws Exception {
        int userId = authenticate(exchange);
        room.leave(userId);
        send(exchange, 200, Map.of("status", "left"));
    }

    private void onlineMembers(HttpExchange exchange) throws Exception {
        requireOwner(exchange);
        send(exchange, 200, Map.of("userIds", room.memberIds(), "display", room.formatRoster()));
    }

    // ---------- Owner tools ----------

    private void listUsers(HttpExchange exchange) throws Exception {
        requireOwner(exchange);
        List<String> lines = new ArrayList<>();
        for (User user : database.findAll()) {
            lines.add(String.format("  User %-4d %-7s created %s", user.id(), user.role(), user.createdAt().toLocalDate()));
        }
        send(exchange, 200, Map.of("lines", lines));
    }

    private void report(HttpExchange exchange) throws Exception {
        requireOwner(exchange);
        send(exchange, 200, Map.of("text", AuditReport.build(database.findAll(), database.auditEntries())));
    }

    private void exportReport(HttpExchange exchange) throws Exception {
        int owner = requireOwner(exchange);
        String text = AuditReport.build(database.findAll(), database.auditEntries());
        Path file = stateDirectory.resolve("audit-report.txt");
        try (BufferedWriter writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            writer.write(text);
        }
        audit(owner, "REPORT_EXPORTED", "text file written");
        send(exchange, 200, Map.of("message", "Report saved to " + file));
    }

    private void databaseInfo(HttpExchange exchange) throws Exception {
        requireOwner(exchange);
        List<String> lines = new ArrayList<>(database.databaseInfo());
        lines.addAll(database.allTableDescriptions());
        send(exchange, 200, Map.of("lines", lines));
    }

    private void health(HttpExchange exchange) throws Exception {
        requireOwner(exchange);
        send(exchange, 200, Map.of("lines", healthReport()));
    }

    /**
     * Runs three checks at the same time. Callable = a task that returns a value.
     * Future = a ticket we use later to collect that value.
     */
    List<String> healthReport() throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            List<Callable<String>> jobs = new ArrayList<>();
            jobs.add(() -> checkDatabase());
            jobs.add(() -> checkCertificate());
            jobs.add(() -> checkRoom());
            List<Future<String>> tickets = pool.invokeAll(jobs, 5, TimeUnit.SECONDS);
            List<String> lines = new ArrayList<>();
            for (Future<String> ticket : tickets) {
                try {
                    lines.add(ticket.get());                       // wait for the result
                } catch (ExecutionException | CancellationException exception) {
                    lines.add("Check failed or timed out.");
                }
            }
            return lines;
        } finally {
            pool.shutdown();                                       // no new jobs
            pool.awaitTermination(2, TimeUnit.SECONDS);            // wait for running jobs to end
        }
    }

    private String checkDatabase() {
        try { return "Database: OK (" + database.count() + " account(s))"; }
        catch (SQLException exception) { return "Database: DOWN (" + exception.getMessage() + ")"; }
    }

    private String checkCertificate() {
        return "Certificate: OK (fingerprint starts " + fingerprint.substring(0, 16) + ")";
    }

    private String checkRoom() {
        int sent;
        synchronized (counterLock) { sent = messagesSent; }
        return "Room: " + room.size() + " online, " + sessions.size() + " session(s), "
                + invitations.activeInvitations().size() + " active invitation(s), " + sent + " message(s) sent";
    }

    // ---------- Background cleanup (ScheduledExecutorService) ----------

    /** Runs every minute: removes expired invitations and sessions that were idle too long. */
    void cleanup() {
        int purged = invitations.purgeExpired();
        Instant cutoff = Instant.now().minus(IDLE_LIMIT);
        int loggedOut = 0;
        // copy the entries first so we can safely remove from the map while looping
        for (Map.Entry<String, Session> entry : new ArrayList<>(sessions.entrySet())) {
            Session session = entry.getValue();
            if (session.lastSeen.isBefore(cutoff)) {
                sessions.remove(entry.getKey());
                if (!isLoggedIn(session.userId)) room.leave(session.userId);
                loggedOut++;
            }
        }
        if (purged > 0 || loggedOut > 0) {
            System.out.println("Cleanup: " + purged + " expired invitation(s), " + loggedOut + " idle session(s).");
        }
    }

    /** True if this user still has at least one session. */
    private boolean isLoggedIn(int userId) {
        for (Session session : sessions.values()) {
            if (session.userId == userId) return true;
        }
        return false;
    }

    // ---------- Helpers ----------

    /** Writes an audit row. A failed audit write must never break chat, so it is only printed. */
    private void audit(Integer userId, String action, String detail) {
        try { database.logEvent(userId, action, detail); }
        catch (SQLException exception) { System.out.println("Audit log write failed: " + exception.getMessage()); }
    }

    private int authenticate(HttpExchange exchange) throws ValidationException {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) throw new ValidationException("Please log in first.");
        Session session = sessions.get(header.substring(7));
        if (session == null) throw new ValidationException("Session expired. Please log in again.");
        session.lastSeen = Instant.now();
        return session.userId;
    }

    private int requireOwner(HttpExchange exchange) throws ValidationException {
        int userId = authenticate(exchange);
        if (!Member.of(userId).canManageAccounts()) throw new ValidationException("Only the owner can do this.");
        return userId;
    }

    private Map<String, Object> body(HttpExchange exchange) throws IOException, ValidationException {
        byte[] content = exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
        if (content.length > MAX_BODY_BYTES) throw new ValidationException("Request is too large.");
        try { return json.readValue(content, new TypeReference<>() {}); }
        catch (RuntimeException | IOException exception) { throw new ValidationException("Request must contain valid JSON."); }
    }

    private void send(HttpExchange exchange, int status, Object value) throws IOException {
        byte[] bytes = json.writeValueAsBytes(value);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        if (status == 204) { exchange.sendResponseHeaders(status, -1); return; }
        exchange.sendResponseHeaders(status, bytes.length);
        try (var output = exchange.getResponseBody()) { output.write(bytes); }
    }

    private void sendQuietly(HttpExchange exchange, int status, Object value) {
        try { send(exchange, status, value); } catch (IOException ignored) { }
    }

    private static String safeMessage(RuntimeException exception) {
        String message = exception.getMessage();
        return message == null || message.isBlank() ? "Request could not be completed." : message;
    }

    private static String string(Map<String, Object> body, String key) throws ValidationException {
        Object value = body.get(key);
        if (!(value instanceof String text)) throw new ValidationException("Missing or invalid " + key + ".");
        return text;
    }

    private static String optionalString(Map<String, Object> body, String key) {
        Object value = body.get(key);
        return value instanceof String text ? text : "";
    }

    private static int integer(Map<String, Object> body, String key) throws ValidationException {
        Object value = body.get(key);
        if (value instanceof Number number) return number.intValue();
        try { return Integer.parseInt(String.valueOf(value)); }
        catch (NumberFormatException exception) { throw new ValidationException("Missing or invalid " + key + "."); }
    }

    @Override public void close() throws InterruptedException {
        server.stop(1);
        cleaner.shutdownNow();
        workers.shutdownNow();
        cleaner.awaitTermination(2, TimeUnit.SECONDS);
        sessions.clear();
    }

    public static final class ValidationException extends Exception {
        public ValidationException(String message) { super(message); }
    }
}
