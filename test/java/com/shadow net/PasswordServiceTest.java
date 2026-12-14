package com.shadownetx;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordServiceTest {
    private final PasswordService service = new PasswordService();

    @Test void correctPasswordVerifies() throws Exception {
        String hash = service.hash("correct-horse".toCharArray());
        assertTrue(service.verify("correct-horse".toCharArray(), hash));
    }

    @Test void wrongPasswordFails() throws Exception {
        String hash = service.hash("correct-horse".toCharArray());
        assertFalse(service.verify("wrong-password".toCharArray(), hash));
    }

    @Test void samePasswordGivesDifferentHashesBecauseOfSalt() throws Exception {
        assertNotEquals(service.hash("same-password".toCharArray()), service.hash("same-password".toCharArray()));
    }

    @Test void malformedHashIsRejected() throws Exception {
        assertFalse(service.verify("x".toCharArray(), "not-a-hash"));
    }
}
