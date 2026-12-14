package com.shadownetx;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;

class LiveRoomTest {
    @Test void messageReachesOtherMemberButNotSender() throws Exception {
        LiveRoom room = new LiveRoom();
        room.join(1);
        room.join(2);
        room.publish(1, "hello");
        assertEquals("hello", room.awaitMessage(2, Duration.ofSeconds(1)).text());
        assertNull(room.awaitMessage(1, Duration.ofMillis(50)));
    }

    @Test void waitingConsumerIsWokenByProducer() throws Exception {
        LiveRoom room = new LiveRoom();
        room.join(1);
        room.join(2);
        CompletableFuture<LiveRoom.ChatMessage> consumer = CompletableFuture.supplyAsync(() -> {
            try { return room.awaitMessage(2, Duration.ofSeconds(5)); }
            catch (InterruptedException e) { return null; }
        });
        Thread.sleep(200);
        room.publish(1, "wake up");
        assertEquals("wake up", consumer.get().text());
    }

    @Test void sendingWithoutJoiningFails() {
        assertThrows(IllegalStateException.class, () -> new LiveRoom().publish(5, "hi"));
    }

    @Test void queueKeepsOnlyNewest100() throws Exception {
        LiveRoom room = new LiveRoom();
        room.join(1);
        room.join(2);
        for (int i = 1; i <= 120; i++) room.publish(1, "m" + i);
        assertEquals("m21", room.awaitMessage(2, Duration.ofSeconds(1)).text());
    }

    @Test void rosterIsSortedAndInTwoColumns() {
        LiveRoom room = new LiveRoom();
        room.join(3); room.join(1); room.join(2);
        assertEquals(java.util.List.of(1, 2, 3), room.memberIds());
        assertTrue(room.formatRoster().contains("User 1"));
    }

    @Test void memberListCannotBeChangedFromOutside() {
        LiveRoom room = new LiveRoom();
        room.join(1);
        assertThrows(UnsupportedOperationException.class, () -> room.memberIds().add(99));
    }
}
