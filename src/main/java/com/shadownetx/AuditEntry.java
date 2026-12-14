package com.shadownetx;

import java.time.LocalDateTime;

/** One row of the audit_log table. userId can be null (for example a login for an unknown ID). */
public record AuditEntry(int id, Integer userId, String action, String detail, LocalDateTime createdAt) {}
