package com.shadownetx;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/** The same generic class works for String, Integer and our own User type. */
class RepositoryTest {
    @Test void worksWithString() {
        InMemoryRepository<String, String> repo = new InMemoryRepository<>(text -> text);
        repo.store("alpha");
        assertEquals("alpha", repo.findById("alpha").orElseThrow());
        assertEquals(1, repo.count());
    }

    @Test void worksWithInteger() {
        InMemoryRepository<Integer, Integer> repo = new InMemoryRepository<>(number -> number);
        repo.store(7); repo.store(9);
        assertEquals(2, repo.findAll().size());
        assertTrue(repo.findById(5).isEmpty());
    }

    @Test void worksWithUser() {
        InMemoryRepository<User, Integer> repo = new InMemoryRepository<>(User::id);
        repo.store(new User(1, LocalDateTime.now()));
        assertEquals("OWNER", repo.findById(1).orElseThrow().role());
        assertTrue(repo.remove(1));
        assertFalse(repo.remove(1));
    }
}
