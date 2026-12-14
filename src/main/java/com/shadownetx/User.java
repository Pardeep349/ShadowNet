package com.shadownetx;

import java.time.LocalDateTime;

/** One row of the users table (the password hash is never copied into this object). */
public record User(int id, LocalDateTime createdAt) {
    public String role() { return Member.of(id).role(); }
}
