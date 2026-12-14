package com.shadownetx;

import java.time.format.DateTimeFormatter;
import java.util.Collection;
import java.util.Comparator;
import java.util.IntSummaryStatistics;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * Builds the owner's text report from database rows.
 * Each section below uses one Stream/Collectors idea. Read them one by one.
 */
public final class AuditReport {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("dd MMM yyyy HH:mm:ss");

    private AuditReport() {}

    /** Wildcard generic: accepts a collection of Long, Integer, Double... any subclass of Number. */
    static double average(Collection<? extends Number> numbers) {
        if (numbers.isEmpty()) return 0;
        double total = 0;
        for (Number number : numbers) total += number.doubleValue();
        return total / numbers.size();
    }

    public static String build(List<User> users, List<AuditEntry> entries) {
        StringBuilder out = new StringBuilder();
        out.append("=== ShadowNetX audit report ===\n");

        // --- Part 1: accounts (partitioningBy splits a list into true / false groups) ---
        Map<Boolean, List<Integer>> split = users.stream()
                .map(user -> user.id())                                   // User -> its id
                .sorted()
                .collect(Collectors.partitioningBy(id -> id == Member.OWNER_ID));
        List<Integer> owners = split.get(true);
        List<Integer> members = split.get(false);
        // joining glues the numbers into one text: "2, 3, 4"
        String memberText = members.stream().map(String::valueOf).collect(Collectors.joining(", "));
        out.append("Accounts: ").append(users.size())
                .append(" (owners: ").append(owners.size())
                .append(", members: ").append(members.size()).append(")\n");
        out.append("Member IDs: ").append(memberText.isEmpty() ? "none" : memberText).append('\n');

        // --- Part 2: counts (filter + count) ---
        Predicate<AuditEntry> isFailedLogin = entry -> entry.action().equals("LOGIN_FAILED");
        long failedLogins = entries.stream().filter(isFailedLogin).count();
        out.append("Logged events: ").append(entries.size()).append('\n');
        out.append("Failed logins: ").append(failedLogins).append('\n');

        // --- Part 3: events by action (groupingBy + counting; TreeMap keeps names sorted) ---
        Map<String, Long> byAction = entries.stream()
                .collect(Collectors.groupingBy(entry -> entry.action(), TreeMap::new, Collectors.counting()));
        out.append("Events by action:\n");
        if (byAction.isEmpty()) out.append("  (none)\n");
        for (Map.Entry<String, Long> item : byAction.entrySet()) {
            out.append(String.format("  %-18s %d%n", item.getKey(), item.getValue()));
        }

        // --- Part 4: events per user, then min / max / average ---
        Map<Integer, Long> byUser = entries.stream()
                .filter(entry -> entry.userId() != null)
                .collect(Collectors.groupingBy(entry -> entry.userId(), TreeMap::new, Collectors.counting()));
        IntSummaryStatistics stats = byUser.values().stream().mapToInt(count -> count.intValue()).summaryStatistics();
        if (stats.getCount() > 0) {
            out.append(String.format("Events per user: min %d, max %d, average %.1f%n",
                    stats.getMin(), stats.getMax(), average(byUser.values())));
        }

        // --- Part 5: newest event (max + Optional) ---
        Optional<AuditEntry> latest = entries.stream().max(Comparator.comparing(entry -> entry.createdAt()));
        if (latest.isPresent()) {
            out.append("Latest event: ").append(latest.get().action())
                    .append(" at ").append(latest.get().createdAt().format(TIME)).append('\n');
        } else {
            out.append("Latest event: none\n");
        }
        return out.toString();
    }
}
