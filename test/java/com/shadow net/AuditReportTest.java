package com.shadownetx;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuditReportTest {
    private static AuditEntry entry(int id, Integer user, String action) {
        return new AuditEntry(id, user, action, "", LocalDateTime.of(2026, 12, 1, 10, 0).plusMinutes(id));
    }

    @Test void countsAccountsAndActions() {
        List<User> users = List.of(new User(1, LocalDateTime.now()), new User(2, LocalDateTime.now()),
                new User(3, LocalDateTime.now()));
        List<AuditEntry> entries = List.of(entry(1, 1, "LOGIN"), entry(2, 2, "LOGIN"),
                entry(3, 2, "LOGIN_FAILED"), entry(4, null, "LOGIN_FAILED"));
        String report = AuditReport.build(users, entries);
        assertTrue(report.contains("Accounts: 3 (owners: 1, members: 2)"));
        assertTrue(report.contains("Member IDs: 2, 3"));
        assertTrue(report.contains("Failed logins: 2"));
        assertTrue(report.contains("LOGIN_FAILED"));
    }

    @Test void emptyDataDoesNotCrash() {
        String report = AuditReport.build(List.of(), List.of());
        assertTrue(report.contains("Logged events: 0"));
        assertTrue(report.contains("Latest event: none"));
    }

    @Test void averageWorksForAnyNumberType() {
        assertEquals(2.0, AuditReport.average(List.of(1, 2, 3)), 0.0001);
        assertEquals(1.5, AuditReport.average(List.of(1L, 2L)), 0.0001);
        assertEquals(0.0, AuditReport.average(List.<Double>of()), 0.0001);
    }
}
